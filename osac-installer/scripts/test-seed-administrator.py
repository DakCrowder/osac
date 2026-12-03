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
                    "OSAC_BOOTSTRAP_ROLE_ID": "provider-role-id",
                    "OSAC_BOOTSTRAP_TENANT": "system",
                    "OSAC_BOOTSTRAP_BINDING_NAME": "bootstrap-provider-admin",
                    "OSAC_BOOTSTRAP_USERNAME": "provider-user",
                },
                clear=True,
            )
        )
        self.keycloak_users = [{"id": "kc-id", "username": "provider-user", "enabled": True}]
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
        self.assertEqual(url.path, "/admin/realms/osac/users")
        username = os.environ["OSAC_BOOTSTRAP_USERNAME"]
        self.assertEqual(url.query, f"username={username}&exact=true&max=2")
        return io.BytesIO(json.dumps(self.keycloak_users).encode())

    def fulfillment_rpc(
        self: SeedAdministratorTest, resource: str, method: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if method == "List":
            tenant = os.environ["OSAC_BOOTSTRAP_TENANT"]
            self.assertIn(f'this.metadata.tenant == "{tenant}"', payload["filter"])
            self.assertIn("this.metadata.deletion_timestamp == null", payload["filter"])
            if resource == "Users":
                username = os.environ["OSAC_BOOTSTRAP_USERNAME"]
                self.assertIn(f'this.spec.username == "{username}"', payload["filter"])
            else:
                binding_name = os.environ["OSAC_BOOTSTRAP_BINDING_NAME"]
                self.assertIn(f'this.metadata.name == "{binding_name}"', payload["filter"])
            self.assertEqual(payload["limit"], 2)
            return {"items": [self.resources[resource]] if resource in self.resources else []}
        if method == "Create":
            obj = {**payload["object"], "id": resource + "-id"}
            if resource == "RoleBindings":
                obj["status"] = {"state": "ROLE_BINDING_STATE_PENDING"}
            self.resources[resource] = obj
            return {"object": obj}
        self.assertEqual(method, "Get")
        self.assertEqual(resource, "Users")
        obj = self.resources[resource]
        self.assertEqual(payload, {"id": obj["id"]})
        obj["status"] = {"keycloakUserId": self.keycloak_users[0]["id"]}
        return {"object": obj}

    def assert_seeded_binding(self: SeedAdministratorTest, username: str, tenant: str, name: str, role_id: str) -> None:
        user = self.resources["Users"]
        self.assertEqual(user["metadata"]["tenant"], tenant)
        self.assertEqual(user["spec"], {"username": username, "enabled": True})
        binding = self.resources["RoleBindings"]
        self.assertEqual(binding["metadata"], {"name": name, "tenant": tenant})
        self.assertEqual(binding["spec"], {"role": {"id": role_id, "tenant": "shared"}, "users": [{"id": user["id"]}]})
        self.assertEqual(binding["status"]["state"], "ROLE_BINDING_STATE_PENDING")

    def test_provider_user_without_legacy_grants_and_replay(self: SeedAdministratorTest) -> None:
        seed.main()
        self.assert_seeded_binding("provider-user", "system", "bootstrap-provider-admin", "provider-role-id")
        self.assertEqual(
            [call.args[:2] for call in self.rpc.call_args_list],
            [
                ("Users", "List"),
                ("Users", "Create"),
                ("Users", "Get"),
                ("RoleBindings", "List"),
                ("RoleBindings", "Create"),
            ],
        )
        self.rpc.reset_mock()
        seed.main()
        self.assertEqual([call.args[1] for call in self.rpc.call_args_list], ["List", "List"])

    def test_tenant_user_without_legacy_grants(self: SeedAdministratorTest) -> None:
        self.keycloak_users = [{"id": "tenant-kc-id", "username": "tenant-user", "enabled": True}]
        with patch.dict(
            os.environ,
            {
                "OSAC_BOOTSTRAP_USERNAME": "tenant-user",
                "OSAC_BOOTSTRAP_MEMBER_ID": "tenant-kc-id",
                "OSAC_BOOTSTRAP_TENANT": "tenant1",
                "OSAC_BOOTSTRAP_BINDING_NAME": "dev-tenant-admin",
                "OSAC_BOOTSTRAP_ROLE_ID": "tenant-role-id",
            },
        ):
            seed.main()
        self.assert_seeded_binding("tenant-user", "tenant1", "dev-tenant-admin", "tenant-role-id")

    def test_disabled_keycloak_user_is_rejected_before_writes(self: SeedAdministratorTest) -> None:
        self.keycloak_users[0]["enabled"] = False
        with self.assertRaisesRegex(RuntimeError, "existing enabled Keycloak user"):
            seed.main()
        self.rpc.assert_not_called()

    def test_tenant_admin_must_match_the_organization_member(self: SeedAdministratorTest) -> None:
        with (
            patch.dict(os.environ, {"OSAC_BOOTSTRAP_MEMBER_ID": "different-id", "OSAC_BOOTSTRAP_TENANT": "tenant1"}),
            self.assertRaisesRegex(RuntimeError, "member of the dev tenant organization"),
        ):
            seed.main()
        self.rpc.assert_not_called()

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
        self.resources["RoleBindings"] = {
            "id": "conflict",
            "metadata": {"name": "bootstrap-provider-admin", "tenant": "system"},
            "spec": {"role": {"id": "another-role", "tenant": "shared"}, "users": [{"id": "Users-id"}]},
        }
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
