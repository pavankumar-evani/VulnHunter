"""Read-only endpoints behind the rebuilt connector pages: GET /api/connections/ticket-links and GET /api/connections/push-preview.
Admin only; neither sends anything or changes anything."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dashboard"))
sys.path.insert(0, str(REPO_ROOT / "cli"))
sys.path.insert(0, str(REPO_ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402

import app as dashboard_app_module  # noqa: E402
import rate_limit  # noqa: E402
from app import app as fastapi_app  # noqa: E402
from auth import users as auth_users  # noqa: E402
from remediation.connections import links  # noqa: E402
from remediation.utils import db as db_module  # noqa: E402

PW = "test-password-123"
FINDINGS = [
    {"id": "FIND-1", "title": "Log4Shell", "severity": "Critical", "cve": "CVE-2021-44228", "kev": {"listed": True}, "epss": {"score": 0.97}, "asset": {"name": "web-01"}},
    {"id": "FIND-2", "title": "Weak TLS", "severity": "Medium", "cve": None, "kev": None, "epss": {"score": 0.1}, "asset": {"name": "web-02"}},
    {"id": "FIND-3", "title": "Old kernel", "severity": "High", "cve": "CVE-2020-1", "kev": {"listed": False}, "epss": None, "asset": {"name": "db-01"}},
]


class ConnectorEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = create_engine(f"sqlite:///{Path(self.tmp.name) / 't.db'}")
        self.patches = [patch.object(db_module, "get_engine", return_value=self.engine),
                        patch.object(dashboard_app_module, "_GLOBAL_API_RATE_LIMITER", rate_limit.RateLimiter(10**9, 60)),
                        patch.object(dashboard_app_module.findings_merge, "load", return_value=FINDINGS)]
        for p in self.patches:
            p.start()
        auth_users.create_user("admin@t.local", PW, "Admin", role="admin", engine=self.engine)
        auth_users.create_user("user@t.local", PW, "User", role="user", engine=self.engine)
        self.client = TestClient(fastapi_app)

    def tearDown(self):
        self.client.close()
        for p in reversed(self.patches):
            p.stop()
        self.engine.dispose()
        self.tmp.cleanup()

    def login(self, email):
        self.client.cookies.clear()
        self.assertEqual(self.client.post("/api/auth/login", json={"email": email, "password": PW}).status_code, 200)

    def test_both_routes_are_admin_only(self):
        for path in ("/api/connections/ticket-links", "/api/connections/push-preview"):
            self.assertEqual(self.client.get(path).status_code, 401)
        self.login("user@t.local")
        for path in ("/api/connections/ticket-links", "/api/connections/push-preview"):
            self.assertEqual(self.client.get(path).status_code, 403)

    def test_ticket_links_lists_newest_first_with_finding_details(self):
        links.upsert("FIND-1", "jira", "SEC-1", "open", connection_id=1, engine=self.engine)
        links.upsert("FIND-2", "servicenow", "INC0001", "in_progress", connection_id=2, engine=self.engine)
        links.upsert("FIND-3", "jira", "SEC-2", "resolved", connection_id=1, engine=self.engine)
        self.login("admin@t.local")
        every = self.client.get("/api/connections/ticket-links").json()
        self.assertEqual([x["external_ref"] for x in every["links"]], ["SEC-2", "INC0001", "SEC-1"])
        self.assertEqual(every["links"][0]["title"], "Old kernel")
        only = self.client.get("/api/connections/ticket-links?system=jira").json()
        self.assertEqual({x["system"] for x in only["links"]}, {"jira"})
        self.assertEqual(only["total"], 2)

    def test_push_preview_applies_the_rule_without_sending(self):
        self.login("admin@t.local")
        default = self.client.get("/api/connections/push-preview").json()
        self.assertEqual(default["matching"], 2)  # Critical and High
        self.assertEqual([s["id"] for s in default["sample"]], ["FIND-1", "FIND-3"])  # KEV first
        kev = self.client.get("/api/connections/push-preview?min_severity=Low&kev_only=true").json()
        self.assertEqual([s["id"] for s in kev["sample"]], ["FIND-1"])
        epss = self.client.get("/api/connections/push-preview?min_severity=Low&min_epss=0.05").json()
        self.assertEqual(epss["matching"], 2)  # FIND-1 and FIND-2; FIND-3 has no EPSS
        capped = self.client.get("/api/connections/push-preview?min_severity=Low&max_per_run=1").json()
        self.assertEqual((capped["matching"], capped["would_send"]), (3, 1))

    def test_push_preview_excludes_findings_already_pushed_by_that_connection(self):
        links.upsert("FIND-1", "jira", "SEC-1", "open", connection_id=7, engine=self.engine)
        self.login("admin@t.local")
        r = self.client.get("/api/connections/push-preview?min_severity=Low&connection_id=7").json()
        self.assertEqual((r["matching"], r["already_pushed"], r["would_send"]), (3, 1, 2))

    def test_push_preview_rejects_a_bad_rule(self):
        self.login("admin@t.local")
        self.assertEqual(self.client.get("/api/connections/push-preview?min_severity=Nope").status_code, 400)
        self.assertEqual(self.client.get("/api/connections/push-preview?min_epss=2").status_code, 400)
        self.assertEqual(self.client.get("/api/connections/push-preview?max_per_run=0").status_code, 400)


if __name__ == "__main__":
    unittest.main()
