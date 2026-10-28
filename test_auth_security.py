import json
import os
import tempfile
import unittest
from unittest.mock import patch

import app
from routes import auth
from werkzeug.security import generate_password_hash


class AuthenticationSecurityTests(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.TemporaryDirectory()
        self.data_dir_patch = patch.object(auth, "DATA_DIR", self.data_dir.name)
        self.users_file_patch = patch.object(
            auth,
            "USERS_FILE",
            os.path.join(self.data_dir.name, "users.json")
        )
        self.data_dir_patch.start()
        self.users_file_patch.start()
        with auth._sessions_lock:
            auth._sessions.clear()
        self.client = app.create_app().test_client()

    def tearDown(self):
        self.data_dir_patch.stop()
        self.users_file_patch.stop()
        self.data_dir.cleanup()

    def test_api_requires_token_and_health_is_public(self):
        response = self.client.post("/api/evidence/upload")
        self.assertEqual(response.status_code, 401)
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(health.headers["X-Frame-Options"], "DENY")
        self.assertEqual(health.headers["Cache-Control"], "no-store")

    def test_wildcard_cors_origin_is_rejected(self):
        with patch.dict(os.environ, {"FORENSICAGENT_ALLOWED_ORIGINS": "*"}):
            with self.assertRaises(ValueError):
                app.create_app()

    def test_registration_creates_limited_session_and_logout_revokes_it(self):
        response = self.client.post("/api/auth/register", json={
            "name": "Investigator",
            "email": "analyst@example.com",
            "password": "a-strong-password",
            "role": "Administrator"
        })
        self.assertEqual(response.status_code, 201)
        token = response.get_json()["token"]

        with open(auth.USERS_FILE, "r", encoding="utf-8") as users_file:
            user = json.load(users_file)["analyst@example.com"]
        self.assertEqual(user["role"], "Digital Forensics Analyst")

        headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.post("/api/evidence/upload", headers=headers).status_code, 400)
        self.assertEqual(self.client.get("/api/auth/verify", headers=headers).status_code, 200)
        self.assertEqual(self.client.post("/api/auth/logout", headers=headers).status_code, 200)
        self.assertEqual(self.client.post("/api/evidence/upload", headers=headers).status_code, 401)

    def test_short_password_is_rejected(self):
        response = self.client.post("/api/auth/register", json={
            "email": "analyst@example.com",
            "password": "short"
        })
        self.assertEqual(response.status_code, 400)

    def test_default_credentials_are_removed(self):
        auth._save_users({
            "investigator@forensic.ai": {
                "email": "investigator@forensic.ai",
                "password_hash": generate_password_hash("Admin@123")
            }
        })
        response = self.client.post("/api/auth/login", json={
            "email": "investigator@forensic.ai",
            "password": "Admin@123"
        })
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("investigator@forensic.ai", auth._load_users())


if __name__ == "__main__":
    unittest.main()
