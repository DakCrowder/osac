"""Ensure an initial User and RoleBinding through the private Fulfillment API."""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import time
from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

SERVER = "fulfillment-internal-api:8001"
CA_FILE = "/etc/ca-bundle/bundle.pem"


class AlreadyExists(Exception):
    pass


def keycloak_user_id(username: str, role_name: str, member_id: str | None) -> str:
    issuer = os.environ["FULFILLMENT_ISSUER_URL"].rstrip("/")
    base, separator, realm = issuer.rpartition("/realms/")
    if not base.startswith("https://") or not separator or not realm or "/" in realm:
        raise RuntimeError("bootstrap requires a Keycloak HTTPS realm issuer")
    admin_url = f"{base}/admin/realms/{realm}"
    context = ssl.create_default_context(cafile=CA_FILE)

    def get(path: str, operation: str) -> list[dict[str, Any]]:
        request = Request(admin_url + path)
        request.add_unredirected_header("Authorization", f"Bearer {os.environ['OSAC_BOOTSTRAP_TOKEN']}")
        try:
            with urlopen(request, context=context, timeout=10) as response:
                return json.load(response)
        except HTTPError as error:
            raise RuntimeError(f"Keycloak {operation} failed (HTTP {error.code})") from None
        except URLError:
            raise RuntimeError(f"Keycloak {operation} failed (transport error)") from None

    query = urlencode({"username": username, "exact": "true", "max": 2})
    users = get(f"/users?{query}", "user lookup")
    if (
        len(users) != 1
        or users[0].get("username") != username
        or not users[0].get("enabled")
        or users[0].get("serviceAccountClientId")
    ):
        raise RuntimeError("configured administrator must be an existing enabled Keycloak user")
    user_id = users[0]["id"]
    if role_name == "tenant-admin" and user_id != member_id:
        raise RuntimeError("configured administrator must be a member of the dev tenant organization")

    user_path = f"/users/{quote(user_id, safe='')}"
    roles = get(f"{user_path}/role-mappings/realm/composite", "realm role lookup")
    if any(role.get("name") == role_name for role in roles):
        return user_id
    if role_name == "cloud-provider-admin":
        groups = get(f"{user_path}/groups?search=admins", "group lookup")
        if any(group.get("name") == "admins" for group in groups):
            return user_id
    raise RuntimeError("configured administrator does not have the required legacy Keycloak grant")


def request(resource: str, method: str, payload: dict[str, Any]) -> dict[str, Any]:
    service = f"osac.private.v1.{resource}/{method}"
    result = subprocess.run(
        [
            "/opt/osac-bootstrap-bin/grpcurl",
            "-expand-headers",
            "-H",
            "authorization: Bearer ${OSAC_BOOTSTRAP_TOKEN}",
            "-cacert",
            CA_FILE,
            "-max-time",
            "10",
            "-d",
            "@",
            SERVER,
            service,
        ],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        code = next(
            (line.split(":", 1)[1].strip() for line in result.stderr.splitlines() if line.lstrip().startswith("Code:")),
            "transport error",
        )
        if code == "AlreadyExists":
            raise AlreadyExists
        raise RuntimeError(f"{service} failed ({code})")
    return json.loads(result.stdout)


def ensure(resource: str, filter_: str, body: dict[str, Any]) -> dict[str, Any]:
    query = {"filter": filter_, "limit": 2}
    items = request(resource, "List", query).get("items", [])
    if len(items) > 1:
        raise RuntimeError(f"ambiguous bootstrap {resource}")
    if items:
        return items[0]
    try:
        return request(resource, "Create", {"object": body})["object"]
    except AlreadyExists:
        items = request(resource, "List", query).get("items", [])
        if len(items) != 1:
            raise RuntimeError(f"bootstrap {resource} conflicts with an existing resource") from None
        return items[0]


def wait_for(
    collection: str,
    resource: dict[str, Any],
    predicate: Callable[[dict[str, Any]], bool],
    deadline: float,
    message: str,
) -> dict[str, Any]:
    while not predicate(resource):
        if time.monotonic() >= deadline:
            raise RuntimeError(message)
        time.sleep(3)
        resource = request(collection, "Get", {"id": resource["id"]})["object"]
    return resource


def main() -> None:
    role_id = os.environ["OSAC_BOOTSTRAP_ROLE_ID"]
    role_name = os.environ["OSAC_BOOTSTRAP_ROLE_NAME"]
    tenant = os.environ["OSAC_BOOTSTRAP_TENANT"]
    binding_name = os.environ["OSAC_BOOTSTRAP_BINDING_NAME"]
    username = os.environ["OSAC_BOOTSTRAP_USERNAME"]
    expected_id = keycloak_user_id(username, role_name, os.environ.get("OSAC_BOOTSTRAP_MEMBER_ID"))
    deadline = time.monotonic() + 300
    tenant_filter = f"this.metadata.tenant == {json.dumps(tenant)}"
    user = ensure(
        "Users",
        f"{tenant_filter} && this.spec.username == {json.dumps(username)}"
        " && this.metadata.deletion_timestamp == null",
        {"metadata": {"name": binding_name, "tenant": tenant}, "spec": {"username": username, "enabled": True}},
    )
    if not user.get("spec", {}).get("enabled"):
        raise RuntimeError("bootstrap User is disabled")
    user = wait_for(
        "Users",
        user,
        lambda obj: obj.get("status", {}).get("keycloakUserId"),
        deadline,
        "configured administrator did not resolve to a Keycloak user",
    )
    if user["status"]["keycloakUserId"] != expected_id:
        raise RuntimeError("bootstrap User is linked to a different Keycloak identity")

    def binding_ready(obj: dict[str, Any]) -> bool:
        spec = obj.get("spec", {})
        if (
            spec.get("role", {}).get("id") != role_id
            or [ref.get("id") for ref in spec.get("users", [])] != [user["id"]]
            or spec.get("serviceAccounts")
        ):
            raise RuntimeError("bootstrap RoleBinding has unexpected contents")
        state = obj.get("status", {}).get("state")
        if state == "ROLE_BINDING_STATE_FAILED":
            raise RuntimeError("administrator RoleBinding synchronization failed")
        return state == "ROLE_BINDING_STATE_READY"

    binding = ensure(
        "RoleBindings",
        f"{tenant_filter} && this.metadata.name == {json.dumps(binding_name)}"
        " && this.metadata.deletion_timestamp == null",
        {
            "metadata": {"name": binding_name, "tenant": tenant},
            "spec": {"role": {"id": role_id, "tenant": "shared"}, "users": [{"id": user["id"]}]},
        },
    )
    wait_for(
        "RoleBindings", binding, binding_ready, deadline, "administrator RoleBinding did not synchronize to Keycloak"
    )


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Administrator bootstrap failed: {error}") from None
