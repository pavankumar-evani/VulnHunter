"""Read-only impact previews for the policy studios: remediation/config/policy_preview.py and POST /api/priority-rules/preview, /api/remediation-policy/preview,
plus the additive fields on GET /api/run. Nothing here writes a rules file."""
import copy
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (REPO_ROOT / "dashboard", REPO_ROOT / "cli", REPO_ROOT):
    sys.path.insert(0, str(p))

import yaml  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import app as fastapi_app  # noqa: E402
from remediation.config import policy_preview, priority_engine, remediation_policy_engine  # noqa: E402

client = TestClient(fastapi_app)


def finding(fid, severity="High", name="WEB-01", atype="windows-server", kev=False, epss=None, scan_type=None):
    return {"id": fid, "title": f"t {fid}", "severity": severity, "asset": {"name": name, "type": atype}, "kev": {"listed": kev} if kev else None,
            "epss": {"score": epss} if epss is not None else None, "first_seen": "2026-01-01", "scan_type": scan_type}


class PriorityImpactTests(unittest.TestCase):
    def setUp(self):
        self.rules = priority_engine.load_rules()

    def test_identical_rules_change_nothing(self):
        out = policy_preview.priority_impact([finding("A"), finding("B", "Low")], self.rules, copy.deepcopy(self.rules))
        self.assertEqual(out["changed"], 0)
        self.assertEqual(out["moves"], {})
        self.assertEqual(out["total"], 2)

    def test_a_lower_threshold_moves_findings_up_and_lists_the_move(self):
        cand = copy.deepcopy(self.rules)
        cand["priority_thresholds"]["Critical"] = 1
        findings = [finding("A", "High"), finding("B", "Low")]
        out = policy_preview.priority_impact(findings, self.rules, cand)
        self.assertGreaterEqual(out["changed"], 1)
        self.assertTrue(any(k.endswith("-> Critical") for k in out["moves"]))
        self.assertEqual(sum(out["by_tier_after"].values()), 2)
        self.assertTrue(all("from" in e and "to" in e for e in out["examples"]))

    def test_turning_kev_override_off_moves_a_kev_finding_down(self):
        cand = copy.deepcopy(self.rules)
        cand["kev_override"]["enabled"] = False
        out = policy_preview.priority_impact([finding("K", "Low", name="zz9", atype="printer", kev=True)], self.rules, cand)
        self.assertEqual(out["changed"], 1)
        self.assertEqual(out["moves"], {"Critical -> Low": 1})

    def test_problems_name_missing_sections_and_bad_days(self):
        self.assertEqual(policy_preview.priority_problems(self.rules), [])
        bad = copy.deepcopy(self.rules)
        del bad["priority_thresholds"]
        bad["sla_days"]["High"] = 0
        problems = policy_preview.priority_problems(bad)
        self.assertTrue(any("priority_thresholds" in p for p in problems))
        self.assertTrue(any("sla_days.High" in p for p in problems))
        self.assertTrue(policy_preview.priority_problems([1, 2]))


class PolicyImpactTests(unittest.TestCase):
    def setUp(self):
        self.rules = remediation_policy_engine.load_rules()

    def test_identical_policy_changes_nothing(self):
        out = policy_preview.policy_impact([finding("A"), finding("B", scan_type="sca")], self.rules, copy.deepcopy(self.rules))
        self.assertEqual(out["changed"], 0)

    def test_changing_a_default_cadence_is_counted_per_field_and_domain(self):
        cand = copy.deepcopy(self.rules)
        cand["policies"]["default"]["cadence"] = "yearly" if cand["policies"]["default"]["cadence"] != "yearly" else "weekly"
        out = policy_preview.policy_impact([finding("A", scan_type="no-such-domain")], self.rules, cand)
        self.assertEqual(out["changed"], 1)
        self.assertEqual(out["by_field"], {"cadence": 1})
        self.assertEqual(out["by_domain"], {"default": 1})
        self.assertEqual(out["examples"][0]["changes"][0]["field"], "cadence")

    def test_problems(self):
        self.assertEqual(policy_preview.policy_problems(self.rules), [])
        bad = copy.deepcopy(self.rules)
        del bad["policies"]["default"]
        bad["policies"]["os"]["change_type"] = "whenever"
        problems = policy_preview.policy_problems(bad)
        self.assertTrue(any("default" in p for p in problems))
        self.assertTrue(any("change_type" in p for p in problems))


class PolicySaveAuditTests(unittest.TestCase):
    """_audit_policy_save writes one activity-log row (who, counts, and the changed lines) that the studios show as their history."""

    def setUp(self):
        import tempfile
        from unittest.mock import patch
        from sqlalchemy import create_engine
        from remediation.utils import db as db_module
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = create_engine(f"sqlite:///{Path(self.tmp.name) / 't.db'}")
        self.patch = patch.object(db_module, "get_engine", return_value=self.engine)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.engine.dispose()
        self.tmp.cleanup()

    def test_row_carries_counts_and_diff(self):
        import app as app_module
        from remediation.audit import activity_log
        app_module._audit_policy_save({"email": "a@x.test"}, "policy.priority_rules.save", "a: 1\nb: 2\n", "a: 1\nb: 3\nc: 4\n")
        rows = activity_log.list_activity(action="policy.priority_rules.save")
        self.assertEqual(len(rows), 1)
        d = rows[0]["details"]
        self.assertEqual((d["added"], d["removed"]), (2, 1))
        self.assertIn("+b: 3", d["diff"])
        self.assertEqual(rows[0]["actor"], "a@x.test")

    def test_diff_is_left_out_when_the_file_holds_personal_data(self):
        import app as app_module
        from remediation.audit import activity_log
        app_module._audit_policy_save({"email": "a@x.test"}, "policy.report_schedule.save", "subscriptions: []\n", "subscriptions:\n  - recipients: [p@x.test]\n", with_diff=False)
        d = activity_log.list_activity(action="policy.report_schedule.save")[0]["details"]
        self.assertNotIn("diff", d)
        self.assertEqual(d["added"], 2)


class PreviewRoutesTests(unittest.TestCase):
    def test_priority_preview_with_the_saved_text_changes_nothing_and_writes_nothing(self):
        text = priority_engine.DEFAULT_RULES_PATH.read_text(encoding="utf-8")
        r = client.post("/api/priority-rules/preview", json={"rules_text": text})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["changed"], 0)
        self.assertEqual(set(body["by_tier_before"]), {"Critical", "High", "Medium", "Low"})
        self.assertEqual(priority_engine.DEFAULT_RULES_PATH.read_text(encoding="utf-8"), text)

    def test_priority_preview_reports_a_move(self):
        rules = yaml.safe_load(priority_engine.DEFAULT_RULES_PATH.read_text(encoding="utf-8"))
        rules["priority_thresholds"]["Critical"] = 0
        r = client.post("/api/priority-rules/preview", json={"rules_text": yaml.safe_dump(rules)})
        self.assertEqual(r.status_code, 200)
        self.assertGreater(r.json()["changed"], 0)

    def test_priority_preview_rejects_bad_yaml_and_incomplete_documents(self):
        self.assertEqual(client.post("/api/priority-rules/preview", json={"rules_text": "a: [unclosed"}).status_code, 400)
        r = client.post("/api/priority-rules/preview", json={"rules_text": "sla_days: {Critical: 1}"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("Missing section", r.json()["detail"])

    def test_policy_preview(self):
        text = remediation_policy_engine.DEFAULT_RULES_PATH.read_text(encoding="utf-8")
        r = client.post("/api/remediation-policy/preview", json={"rules_text": text})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["changed"], 0)
        self.assertEqual(client.post("/api/remediation-policy/preview", json={"rules_text": "policies: {}"}).status_code, 400)
        self.assertEqual(remediation_policy_engine.DEFAULT_RULES_PATH.read_text(encoding="utf-8"), text)

    def test_run_page_data_keeps_its_fields_and_adds_the_allowance(self):
        d = client.get("/api/run").json()
        self.assertIn("audit_log", d)
        self.assertIn("default_budget", d)
        self.assertEqual(d["max_budget"], 500)
        self.assertIn("limit", d["ai_allowance"])


if __name__ == "__main__":
    unittest.main()
