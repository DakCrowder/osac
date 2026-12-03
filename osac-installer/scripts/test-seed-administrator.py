#!/usr/bin/env python3
"""Exercise the administrator seeder with simulated Keycloak and Fulfillment APIs."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import ssl
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit
from urllib.request import Request

SCRIPT = Path(__file__).resolve().parents[1] / "charts/osac/files/seed-administrator.py"
SPEC = importlib.util.spec_from_file_location("seed_administrator", SCRIPT)
seed = importlib.util.module_from_spec(SPEC)
with patch.object(sys, "dont_write_bytecode", True):
    SPEC.loader.exec_module(seed)


class SeedAdministratorTest(unittest.TestCase):
    def setUp(self: SeedAdministratorTest) -> None:
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "FULFILLMENT_ISSUER_URL": "https://keycloak.test/realms/osac",
                    "OSAC_BOOTSTRAP_TOKEN": "test-token",
                    "OSAC_BOOTSTRAP_ROLE_ID": "role-id",
                    "OSAC_BOOTSTRAP_ROLE_NAME": "cloud-provider-admin",
                    "OSAC_BOOTSTRAP_TENANT": "system",
                    "OSAC_BOOTSTRAP_BINDING_NAME": "bootstrap-provider-admin",
                    "OSAC_BOOTSTRAP_USERNAME": "admin",
                },
                clear=True,
            )
        )
        self.keycloak = {
            "/users?username=admin&exact=true&max=2": [{"id": "kc-id", "username": "admin", "enabled": True}],
            "/users/kc-id/role-mappings/realm/composite": [],
            "/users/kc-id/groups?search=admins": [{"name": "admins"}],
        }
        self.tls = self.enterContext(patch.object(seed.ssl, "create_default_context"))
        self.enterContext(patch.object(seed, "urlopen", side_effect=self.keycloak_get))
        self.enterContext(patch.object(seed.time, "sleep"))
        self.resources = {}
        self.rpc = self.enterContext(patch.object(seed, "request", side_effect=self.fulfillment_rpc))

    def keycloak_get(
        self: SeedAdministratorTest, request: Request, *, context: ssl.SSLContext, timeout: int
    ) -> io.BytesIO:
        url = urlsplit(request.full_url)
        self.assertEqual(url.hostname, "keycloak.test")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
        self.assertIs(context, self.tls.return_value)
        self.assertEqual(timeout, 10)
        route = url.path.removeprefix("/admin/realms/osac")
        if url.query:
            route += f"?{url.query}"
        return io.BytesIO(json.dumps(self.keycloak[route]).encode())

    def fulfillment_rpc(
        self: SeedAdministratorTest, resource: str, method: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if method == "List":
            self.assertIn('this.metadata.tenant == "system"', payload["filter"])
            self.assertIn("this.metadata.deletion_timestamp == null", payload["filter"])
            self.assertEqual(payload["limit"], 2)
            return {"items": [self.resources[resource]] if resource in self.resources else []}
        if method == "Create":
            obj = {**payload["object"], "id": resource + "-id"}
            self.resources[resource] = obj
            return {"object": obj}
        self.assertEqual(method, "Get")
        obj = self.resources[resource]
        self.assertEqual(payload, {"id": obj["id"]})
        if resource == "Users":
            obj["status"] = {"keycloakUserId": "kc-id"}
        else:
            obj["status"] = {"state": "ROLE_BINDING_STATE_READY"}
        return {"object": obj}

    def test_first_run_and_replay(self: SeedAdministratorTest) -> None:
        seed.main()
        self.assertEqual(self.resources["Users"]["spec"], {"username": "admin", "enabled": True})
        binding = self.resources["RoleBindings"]
        self.assertEqual(binding["metadata"], {"name": "bootstrap-provider-admin", "tenant": "system"})
        self.assertEqual(
            binding["spec"], {"role": {"id": "role-id", "tenant": "shared"}, "users": [{"id": "Users-id"}]}
        )
        self.rpc.reset_mock()
        seed.main()
        self.assertEqual([call.args[1] for call in self.rpc.call_args_list], ["List", "List"])

    def test_unprivileged_user_is_rejected_before_writes(self: SeedAdministratorTest) -> None:
        self.keycloak["/users/kc-id/groups?search=admins"] = [{"name": "admins-extra"}]
        with self.assertRaisesRegex(RuntimeError, "required legacy Keycloak grant"):
            seed.main()
        self.rpc.assert_not_called()

    def test_tenant_admin_must_match_the_organization_member(self: SeedAdministratorTest) -> None:
        self.keycloak["/users/kc-id/role-mappings/realm/composite"] = [{"name": "tenant-admin"}]
        self.assertEqual(seed.keycloak_user_id("admin", "tenant-admin", "kc-id"), "kc-id")
        with self.assertRaisesRegex(RuntimeError, "member of the dev tenant organization"):
            seed.keycloak_user_id("admin", "tenant-admin", "different-id")

    def test_stale_user_link_is_rejected_before_binding(self: SeedAdministratorTest) -> None:
        self.resources["Users"] = {
            "id": "stale",
            "spec": {"enabled": True},
            "status": {"keycloakUserId": "old-keycloak-id"},
        }
        with self.assertRaisesRegex(RuntimeError, "linked to a different Keycloak identity"):
            seed.main()
        self.assertEqual([call.args[0] for call in self.rpc.call_args_list], ["Users"])

    def test_conflicting_binding_is_rejected(self: SeedAdministratorTest) -> None:
        self.resources["RoleBindings"] = {"id": "conflict", "spec": {"role": {"id": "another-role"}}}
        with self.assertRaisesRegex(RuntimeError, "RoleBinding has unexpected contents"):
            seed.main()
        self.assertEqual(self.resources["RoleBindings"]["id"], "conflict")

    def test_concurrent_create_reuses_matching_resource(self: SeedAdministratorTest) -> None:
        conflicting = seed.AlreadyExists()
        user = {"id": "existing-id"}
        self.rpc.side_effect = [{"items": []}, conflicting, {"items": [user]}]
        self.assertEqual(seed.ensure("Users", "filter", {}), user)
        self.assertEqual([call.args[1] for call in self.rpc.call_args_list], ["List", "Create", "List"])


if __name__ == "__main__":
    unittest.main()
