"""Ensure an initial User and RoleBinding through the private Fulfillment API."""

import json
import os
import subprocess
import time

SERVER = "fulfillment-internal-api:8001"
ROLE_ID = os.environ["OSAC_BOOTSTRAP_ROLE_ID"]
TENANT = os.environ["OSAC_BOOTSTRAP_TENANT"]
BINDING_NAME = os.environ["OSAC_BOOTSTRAP_BINDING_NAME"]
USERNAME = os.environ["OSAC_BOOTSTRAP_USERNAME"]
DEADLINE = time.monotonic() + 300


class AlreadyExists(Exception):
    pass


def request(resource, method, payload):
    service = f"osac.private.v1.{resource}/{method}"
    result = subprocess.run(
        ["/opt/osac-bootstrap-bin/grpcurl", "-expand-headers",
         "-H", "authorization: Bearer ${OSAC_BOOTSTRAP_TOKEN}",
         "-cacert", "/etc/ca-bundle/bundle.pem",
         "-max-time", "10", "-d", "@", SERVER, service],
        input=json.dumps(payload), text=True, capture_output=True, timeout=15,
        check=False,
    )
    if result.returncode != 0:
        code = next(
            (line.split(":", 1)[1].strip() for line in result.stderr.splitlines()
             if line.lstrip().startswith("Code:")),
            "transport error",
        )
        if code == "AlreadyExists":
            raise AlreadyExists
        raise RuntimeError(f"{service} failed ({code})")
    return json.loads(result.stdout)


def ensure(resource, filter_, body):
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


def wait_for(collection, resource, predicate, message):
    while not predicate(resource):
        if time.monotonic() >= DEADLINE:
            raise RuntimeError(message)
        time.sleep(3)
        resource = request(collection, "Get", {"id": resource["id"]})["object"]
    return resource


def main():
    tenant_filter = f"this.metadata.tenant == {json.dumps(TENANT)}"
    username_filter = json.dumps(USERNAME)
    user = ensure(
        "Users",
        f"{tenant_filter} && this.spec.username == {username_filter}"
        " && this.metadata.deletion_timestamp == null",
        {"metadata": {"name": BINDING_NAME, "tenant": TENANT},
         "spec": {"username": USERNAME, "enabled": True}},
    )
    if not user.get("spec", {}).get("enabled"):
        raise RuntimeError("bootstrap User is disabled")
    user = wait_for(
        "Users", user, lambda obj: obj.get("status", {}).get("keycloakUserId"),
        "configured administrator did not resolve to a Keycloak user",
    )
    binding = ensure(
        "RoleBindings",
        f"{tenant_filter} && this.metadata.name == {json.dumps(BINDING_NAME)}"
        " && this.metadata.deletion_timestamp == null",
        {"metadata": {"name": BINDING_NAME, "tenant": TENANT},
         "spec": {"role": {"id": ROLE_ID, "tenant": "shared"},
                  "users": [{"id": user["id"]}]}},
    )
    spec = binding.get("spec", {})
    if spec.get("role", {}).get("id") != ROLE_ID or [u["id"] for u in spec.get("users", [])] != [user["id"]]:
        raise RuntimeError("bootstrap RoleBinding has unexpected contents")
    wait_for(
        "RoleBindings", binding,
        lambda obj: obj.get("status", {}).get("state") == "ROLE_BINDING_STATE_READY",
        "administrator RoleBinding did not synchronize to Keycloak",
    )


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Administrator bootstrap failed: {error}") from None
