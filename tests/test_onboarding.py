"""First-run checklist: the pure builder and the GET /api/onboarding route (login needed, admin-only steps hidden from others, no secret values)."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dashboard"))
sys.path.insert(0, str(REPO_ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402

import app as dashboard_app_module  # noqa: E402
import onboarding_api  # noqa: E402
import rate_limit  # noqa: E402
from app import app as fastapi_app  # noqa: E402
from auth import users as auth_users  # noqa: E402
from remediation import onboarding  # noqa: E402
from remediation.utils import db as db_module  # noqa: E402


class ChecklistBuilder(unittest.TestCase):
    def test_nothing_known_means_nothing_done(self):
        out = onboarding.build_checklist({}, True)
        self.assertEqual(out["done"], 0)
        self.assertEqual(out["total"], 6)  # SSO is optional and not counted
        self.assertTrue(all(not s["done"] for s in out["steps"]))

    def test_each_step_reports_what_was_observed(self):
        facts = {"connections": 2, "findings": 40, "owned_assets": 3, "teams": 1, "session_secret": True, "sso": False, "backup_found": True, "simulated_assets": 5}
        out = onboarding.build_checklist(facts, True)
        by = {s["id"]: s for s in out["steps"]}
        self.assertTrue(by["connections"]["done"] and by["first_scan"]["done"] and by["backup"]["done"])
        self.assertFalse(by["sso"]["done"])
        self.assertEqual(out["done"], 6)
        self.assertIn("simulated", by["first_scan"]["detail"])

    def test_non_admin_sees_only_their_steps(self):
        out = onboarding.build_checklist({"findings": 1}, False)
        self.assertEqual([s["id"] for s in out["steps"]], ["first_scan", "owners"])

    def test_garbage_counts_are_not_done(self):
        out = onboarding.build_checklist({"connections": "lots", "findings": None}, True)
        self.assertEqual(out["done"], 0)


class OnboardingRoute(unittest.TestCase):
    PW = "test-password-123"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = create_engine(f"sqlite:///{Path(self.tmp.name) / 't.db'}")
        self.p = [patch.object(db_module, "get_engine", return_value=self.engine),
                  patch.object(dashboard_app_module, "_GLOBAL_API_RATE_LIMITER", rate_limit.RateLimiter(10**9, 60)),
                  patch.object(onboarding_api, "_backup_found", return_value=False)]
        for x in self.p:
            x.start()
        auth_users.create_user("admin@t.local", self.PW, "Admin", role="admin", engine=self.engine)
        auth_users.create_user("user@t.local", self.PW, "User", role="user", engine=self.engine)
        self.client = TestClient(fastapi_app)

    def tearDown(self):
        self.client.close()
        for x in reversed(self.p):
            x.stop()
        self.engine.dispose()
        self.tmp.cleanup()

    def login(self, email):
        self.client.cookies.clear()
        self.client.post("/api/auth/login", json={"email": email, "password": self.PW})

    def test_needs_a_login(self):
        self.client.cookies.clear()
        self.assertEqual(self.client.get("/api/onboarding").status_code, 401)

    def test_admin_gets_all_steps_and_no_secret_values(self):
        self.login("admin@t.local")
        with patch.dict("os.environ", {"QUANTA_SESSION_SECRET": "super-secret-value-123"}):
            r = self.client.get("/api/onboarding")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(len(body["steps"]), 7)
        self.assertNotIn("super-secret-value-123", r.text)
        self.assertTrue(next(s for s in body["steps"] if s["id"] == "session_secret")["done"])

    def test_non_admin_gets_fewer_steps(self):
        self.login("user@t.local")
        body = self.client.get("/api/onboarding").json()
        self.assertEqual({s["id"] for s in body["steps"]}, {"first_scan", "owners"})


if __name__ == "__main__":
    unittest.main()
