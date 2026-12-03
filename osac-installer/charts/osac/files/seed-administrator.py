"""Ensure an initial User and RoleBinding through the private Fulfillment API."""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

SERVER = "fulfillment-internal-api:8001"
CA_FILE = "/etc/ca-bundle/bundle.pem"


class AlreadyExists(Exception):
    pass


def keycloak_user_id(username: str) -> str:
    issuer = os.environ["FULFILLMENT_ISSUER_URL"].rstrip("/")
    base, separator, realm = issuer.rpartition("/realms/")
    if not base.startswith("https://") or not separator or not realm or "/" in realm:
        raise RuntimeError("bootstrap requires a Keycloak HTTPS realm issuer")
    query = urlencode({"username": username, "exact": "true", "max": 2})
    request = Request(f"{base}/admin/realms/{realm}/users?{query}")
    request.add_unredirected_header("Authorization", f"Bearer {os.environ['OSAC_BOOTSTRAP_TOKEN']}")
    context = ssl.create_default_context(cafile=CA_FILE)
    try:
        with urlopen(request, context=context, timeout=10) as response:
            users = json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"Keycloak user lookup failed (HTTP {error.code})") from None
    except URLError:
        raise RuntimeError("Keycloak user lookup failed (transport error)") from None

    if (
        len(users) != 1
        or users[0].get("username") != username
        or not users[0].get("enabled")
        or users[0].get("serviceAccountClientId")
    ):
        raise RuntimeError("configured administrator must be an existing enabled Keycloak user")
    return users[0]["id"]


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


def main() -> None:
    role_id = os.environ["OSAC_BOOTSTRAP_ROLE_ID"]
    tenant = os.environ["OSAC_BOOTSTRAP_TENANT"]
    binding_name = os.environ["OSAC_BOOTSTRAP_BINDING_NAME"]
    username = os.environ["OSAC_BOOTSTRAP_USERNAME"]
    expected_id = keycloak_user_id(username)
    member_id = os.environ.get("OSAC_BOOTSTRAP_MEMBER_ID")
    if member_id is not None and member_id != expected_id:
        raise RuntimeError("configured administrator must be a member of the dev tenant organization")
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
    # The RoleBinding reconciler needs the linked identity for role assignment.
    while not user.get("status", {}).get("keycloakUserId"):
        if time.monotonic() >= deadline:
            raise RuntimeError("configured administrator did not resolve to a Keycloak user")
        time.sleep(3)
        user = request("Users", "Get", {"id": user["id"]})["object"]
    if user["status"]["keycloakUserId"] != expected_id:
        raise RuntimeError("bootstrap User is linked to a different Keycloak identity")

    binding = ensure(
        "RoleBindings",
        f"{tenant_filter} && this.metadata.name == {json.dumps(binding_name)}"
        " && this.metadata.deletion_timestamp == null",
        {
            "metadata": {"name": binding_name, "tenant": tenant},
            "spec": {"role": {"id": role_id, "tenant": "shared"}, "users": [{"id": user["id"]}]},
        },
    )
    metadata = binding.get("metadata", {})
    spec = binding.get("spec", {})
    if (
        metadata.get("name") != binding_name
        or metadata.get("tenant") != tenant
        or spec.get("role", {}).get("id") != role_id
        or [ref.get("id") for ref in spec.get("users", [])] != [user["id"]]
        or spec.get("serviceAccounts")
    ):
        raise RuntimeError("bootstrap RoleBinding has unexpected contents")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Administrator bootstrap failed: {error}") from None
