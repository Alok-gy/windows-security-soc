"""Unit and API tests for SOC Analyst Sign Up & PBKDF2 authentication."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import create_app


class TestAnalystSignup(unittest.TestCase):
    def test_first_time_signup_login_and_dashboard_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "signup.db")
            client = TestClient(create_app(db_path=db_path, require_auth=True))

            # Fresh DB requires signup first
            st = client.get("/api/auth/status").json()
            self.assertTrue(st["auth_enabled"])
            self.assertFalse(st["authenticated"])
            self.assertFalse(st["has_users"])
            self.assertTrue(st["needs_signup"])

            # Protected API blocked before signup
            self.assertEqual(client.get("/api/overview").status_code, 401)
            self.assertEqual(client.get("/api/agents").status_code, 401)

            # Password mismatch / too short rejected
            self.assertEqual(client.post("/api/auth/signup", json={"username": "alok", "password": "secret123", "confirm_password": "wrong"}).status_code, 400)
            self.assertEqual(client.post("/api/auth/signup", json={"username": "alok", "password": "123", "confirm_password": "123"}).status_code, 400)

            # Valid signup creates admin user and logs them in automatically
            su = client.post("/api/auth/signup", json={"username": "alok_admin", "password": "StrongPassword123", "confirm_password": "StrongPassword123"})
            self.assertEqual(su.status_code, 201)
            self.assertTrue(su.json()["authenticated"])
            self.assertEqual(su.json()["username"], "alok_admin")
            self.assertEqual(su.json()["role"], "admin")
            tok = su.json()["token"]
            csrf = su.cookies.get("soc_csrf")

            # Now needs_signup is False and user can access dashboard APIs
            st2 = client.get("/api/auth/status", headers={"Authorization": f"Bearer {tok}"}).json()
            self.assertTrue(st2["has_users"])
            self.assertFalse(st2["needs_signup"])
            self.assertTrue(st2["authenticated"])
            self.assertEqual(client.get("/api/overview", headers={"Authorization": f"Bearer {tok}"}).status_code, 200)

            # Duplicate username rejected (case-insensitive)
            self.assertEqual(client.post("/api/auth/signup", json={"username": "ALOK_ADMIN", "password": "OtherPassword1"}).status_code, 400)

            # Logout revokes session & login works with created account
            self.assertEqual(client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code, 200)
            self.assertEqual(client.get("/api/overview").status_code, 401)

            bad = client.post("/api/auth/login", json={"username": "alok_admin", "password": "WrongPassword"})
            self.assertEqual(bad.status_code, 401)
            good = client.post("/api/auth/login", json={"username": "alok_admin", "password": "StrongPassword123"})
            self.assertEqual(good.status_code, 200)
            self.assertEqual(good.json()["username"], "alok_admin")


if __name__ == "__main__":
    unittest.main()
