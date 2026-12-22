"""Backend role enforcement for the Studio (no UI-only restrictions)."""

import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock as patch

CHATBOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHATBOT))

import roles  # noqa: E402
import server  # noqa: E402
from config import Settings  # noqa: E402


class RoleUnitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.secret = self.dir / "secret"
        self.secret.write_text("local-test-secret-1234567890")

    def directory(self, **extra):
        document = {
            "format": "aegis-studio-users-v1",
            "users": [
                {"name": "admin", "role": "admin", "secret": {"token_file": str(self.secret)}},
                {"name": "editor", "role": "author", "secret": {"token_file": str(self.secret)}},
                {"name": "watch", "role": "auditor", "secret": {"token_file": str(self.secret)}},
            ],
            **extra,
        }
        path = self.dir / ("users" + str(len(list(self.dir.iterdir()))) + ".json")
        path.write_text(json.dumps(document))
        return roles.load_users(path)

    def test_role_matrix(self):
        directory = self.directory()
        admin = roles.authenticate([self.header("admin")], directory)
        editor = roles.authenticate([self.header("editor")], directory)
        watch = roles.authenticate([self.header("watch")], directory)
        self.assertTrue(roles.allowed(admin, "admin"))
        self.assertTrue(roles.allowed(editor, "author"))
        self.assertFalse(roles.allowed(editor, "approve"))
        self.assertTrue(roles.allowed(watch, "read"))
        self.assertFalse(roles.allowed(watch, "author"))
        self.assertFalse(roles.allowed(watch, "approve"))

    def header(self, name, password="local-test-secret-1234567890"):
        return "Basic " + base64.b64encode((name + ":" + password).encode()).decode()

    def test_bad_credentials(self):
        directory = self.directory()
        for header in (
            [],
            ["Bearer x"],
            [self.header("editor", "wrong")],
            [self.header("ghost")],
            [self.header("editor"), self.header("editor")],
        ):
            with self.assertRaises(ValueError):
                roles.authenticate(header, directory)

    def test_tenant_scoping(self):
        directory = self.directory(tenant="acme")
        with self.assertRaises(ValueError):
            roles.authenticate([self.header("admin")], directory)  # user has no tenant

    def test_invalid_directory_rejected(self):
        for document in (
            {
                "format": "aegis-studio-users-v1",
                "users": [{"name": "a", "role": "root", "secret": {"token_env": "X"}}],
            },
            {
                "format": "aegis-studio-users-v1",
                "users": [{"name": "a", "role": "admin", "secret": {"token": "plain"}}],
            },
            {
                "format": "aegis-studio-users-v1",
                "users": [
                    {"name": "a", "role": "admin", "secret": {"token_env": "X"}},
                    {"name": "a", "role": "admin", "secret": {"token_env": "X"}},
                ],
            },
            {"format": "aegis-studio-users-v1", "users": [], "require_independent_approval": "yes"},
        ):
            path = self.dir / ("bad" + str(abs(hash(json.dumps(document)))) + ".json")
            path.write_text(json.dumps(document))
            with self.assertRaises(ValueError):
                roles.load_users(path)

    def test_permission_mapping(self):
        self.assertEqual(roles.permission_for("POST", "/api/compile"), "author")
        self.assertEqual(roles.permission_for("POST", "/api/confirm"), "approve")
        self.assertEqual(roles.permission_for("POST", "/api/operations/pause"), "approve")
        self.assertEqual(roles.permission_for("GET", "/api/audit"), "read")
        self.assertEqual(roles.permission_for("GET", "/api/users"), "admin")


class RoleServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        directory = Path(cls.temp.name)
        users = []
        cls.secrets = {}
        for name, role in (("admin", "admin"), ("editor", "author"), ("watch", "auditor")):
            secret = directory / (name + ".token")
            secret.write_text("studio-test-secret-" + name + "-123456")
            cls.secrets[name] = secret.read_text()
            users.append({"name": name, "role": role, "secret": {"token_file": str(secret)}})
        users_path = directory / "users.json"
        users_path.write_text(json.dumps({"format": "aegis-studio-users-v1", "users": users}))
        cls.env = patch.patch.dict(os.environ, {"AEGIS_STUDIO_USERS": str(users_path)})
        cls.env.start()
        cls.httpd = server.make_server(Settings(), port=0, quiet=True)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.env.stop()
        cls.temp.cleanup()

    def request(self, method, path, name=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if name is not None:
            headers["Authorization"] = (
                "Basic " + base64.b64encode((name + ":" + self.secrets[name]).encode()).decode()
            )
        conn.request(
            method, path, body=json.dumps(body) if body is not None else None, headers=headers
        )
        response = conn.getresponse()
        content = response.read()
        conn.close()
        return response.status, content

    def test_role_restrictions_are_server_side(self):
        status, _ = self.request("GET", "/api/status", "watch")
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/api/compile", "watch", {"document": "ALLOW read"})
        self.assertEqual(status, 403)
        status, _ = self.request("POST", "/api/compile", "editor", {"document": "ALLOW read"})
        self.assertEqual(status, 200)
        self.assertEqual(self.request("GET", "/api/users", "editor")[0], 403)
        status, content = self.request("GET", "/api/users", "admin")
        self.assertEqual(status, 200)
        self.assertEqual(
            {u["name"] for u in json.loads(content)["users"]}, {"admin", "editor", "watch"}
        )

    def test_unauthenticated_is_rejected(self):
        self.assertEqual(self.request("GET", "/api/status")[0], 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
