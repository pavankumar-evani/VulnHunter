"""Pure JavaScript behind the rebuilt Application security, DevSecOps and Remediation pages (appsecLogic.js, policyLogic.js), run under Node: AppSec roll-up maths, the code scan
and plan filters, the run console's validation (spend cap, target folder), report Markdown and schedule edits, and the policy studios' YAML reader, diff and draft/saved pair.
Skipped without Node. The DOM parts of the pages are checked in a real browser (docs/UI_REVAMP_APPSEC.md says what was and was not)."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "js"

REBUILT_PAGES = ["appsec", "remediate", "quanta-scan", "run", "reports", "apiSecurity", "devsecops", "exploitCriteria", "priorityRules", "remediationPolicy", "secureDesign", "threatModels"]


def run_js(body, module):
    uri = (JS / module).as_uri()
    script = f"import * as M from {json.dumps(uri)};\n{body}"
    proc = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


def call(module, expr):
    return run_js(f"console.log(JSON.stringify({expr}));", module)


FINDINGS = [
    {"id": 1, "severity": "Critical", "kev": {"listed": True}, "epss": {"score": 0.9}, "poc_available": True, "scan_type": "sca"},
    {"id": 2, "severity": "Low", "epss": {"score": 0.1}, "scan_type": "dast"},
    {"id": 3, "severity": "High", "status": "closed", "scan_type": "sca"},
    {"id": 4, "scan_type": "infra-vm"},
]


@unittest.skipUnless(NODE, "node is not installed")
class AppSecHubLogicTests(unittest.TestCase):
    def test_categories_follow_cwe_then_file_name_then_other(self):
        out = call("appsecLogic.js", '[M.categoryFor("CWE-89","a.py"), M.categoryFor(null,"Dockerfile"), M.categoryFor("CWE-1","x"), M.categoryFor("CWE-798, CWE-1","x")]')
        self.assertEqual(out, ["Injection", "Container", "Other", "Secrets"])

    def test_queue_links_keep_only_real_parameters(self):
        self.assertEqual(call("appsecLogic.js", 'M.queueHref({category:"sca",kevOnly:true,q:"",x:false})'), "/queue?category=sca&kevOnly=true")
        self.assertEqual(call("appsecLogic.js", "M.queueHref({})"), "/queue")

    def test_application_findings_skip_closed_and_infrastructure(self):
        self.assertEqual(call("appsecLogic.js", f"M.appFindings({json.dumps(FINDINGS)}).map(f=>f.id)"), [1, 2])

    def test_exposure_counts_kev_epss_and_proof_of_concept(self):
        out = call("appsecLogic.js", f"M.exposure(M.appFindings({json.dumps(FINDINGS)}))")
        self.assertEqual(out, {"total": 2, "kev": 1, "highEpss": 1, "both": 1, "ransomware": 0, "poc": 1})

    def test_most_exposed_finding_comes_first(self):
        self.assertEqual(call("appsecLogic.js", f"M.topExposed({json.dumps(FINDINGS)}, 2).map(f=>f.id)"), [1, 3])

    def test_categories_do_not_double_count_the_code_scan_subsets(self):
        sast = [{"Severity": "High", "CWE": "CWE-798", "File": "app.py"}, {"Severity": "Low", "CWE": "CWE-89", "File": "app.py"}]
        out = run_js(f'const rows=M.categoryRows({{sast:{json.dumps(sast)},queue:[{{scan_type:"sca",severity:"High"}}]}}); console.log(JSON.stringify({{total:M.distinctTotal(rows),subset:rows.filter(r=>r.subset).map(r=>r.id)}}));', "appsecLogic.js")
        self.assertEqual(out["total"], 3)
        self.assertEqual(sorted(out["subset"]), ["api-code", "code-secrets", "dockerfile"])

    def test_applications_rank_by_the_readable_sum(self):
        out = call("appsecLogic.js", 'M.rankApplications([{name:"a",critical:0,findings:1},{name:"b",critical:2,kev:1,findings:3,internet_facing:true}]).map(x=>[x.name,x.risk])')
        self.assertEqual(out, [["b", 35.5], ["a", 0.5]])
        self.assertEqual(call("appsecLogic.js", "[M.riskTone(10,10),M.riskTone(4,10),M.riskTone(1,10),M.riskTone(0,0)]"), ["bad", "warn", "good", "good"])

    def test_supply_chain_coverage(self):
        out = call("appsecLogic.js", 'M.supplyChain([{sbom:{},repo:"x",dependency_findings:2},{sbom:null}],["u"])')
        self.assertEqual((out["coverage"], out["withoutSbom"], out["noRepo"], out["unregistered"], out["depFindings"]), (50, 1, 1, 1, 2))
        self.assertEqual(call("appsecLogic.js", "M.supplyChain([],[]).coverage"), 0)

    def test_age_buckets_count_undated_findings_separately(self):
        out = call("appsecLogic.js", 'M.ageBuckets([{first_seen:"2026-01-01"},{first_seen:"2026-02-20"},{first_seen:"x"}], Date.parse("2026-03-01"))')
        self.assertEqual(out["unknown"], 1)
        self.assertEqual(out["buckets"]["0-30 days"], 1)
        self.assertEqual(out["buckets"]["31-60 days"], 1)

    def test_velocity_view_and_hours(self):
        vel = {"proposals": 3, "open_pull_requests": {"count": 2, "waiting_for_review": 1, "failing_checks": 1}, "merged_per_week": [{"merged": 1}, {"merged": 2}], "outcomes": {"verified": 1, "still_present": 0}, "stages": {"created_to_verified": {"median_hours": 30}}}
        out = call("appsecLogic.js", f"M.velocityView({json.dumps(vel)})")
        self.assertEqual((out["open"], out["waiting"], out["failing"], out["merged12"], out["medianToVerified"]), (2, 1, 1, 3, 30))
        self.assertIsNone(call("appsecLogic.js", "M.velocityView(null)"))
        self.assertEqual(call("appsecLogic.js", "[M.fmtHours(null),M.fmtHours(5.2),M.fmtHours(72)]"), ["no data yet", "5 h", "3.0 days"])


PLAN = [
    {"ID": "FIND-1", "Asset": "a", "Title": "t", "CVE": "CVE-1", "Risk Tier": "auto-approvable", "Automation Target": "ansible-unix", "KEV": "Yes"},
    {"ID": "FIND-2", "Asset": "b", "Title": "u", "CVE": "", "Risk Tier": "manual-only", "Automation Target": "manual-only", "KEV": "No"},
]


@unittest.skipUnless(NODE, "node is not installed")
class PlanAndScanLogicTests(unittest.TestCase):
    def test_plan_filters_and_counts(self):
        self.assertEqual(call("appsecLogic.js", f'M.planFilter({json.dumps(PLAN)},{{tier:"manual-only"}}).map(r=>r.ID)'), ["FIND-2"])
        self.assertEqual(call("appsecLogic.js", f"M.planFilter({json.dumps(PLAN)},{{kev:true}}).map(r=>r.ID)"), ["FIND-1"])
        self.assertEqual(call("appsecLogic.js", f'M.planFilter({json.dumps(PLAN)},{{q:"cve-1"}}).length'), 1)
        k = call("appsecLogic.js", f"M.planKpis({json.dumps(PLAN)})")
        self.assertEqual((k["total"], k["kev"], k["auto"], k["manual"], k["noFixer"]), (2, 1, 1, 1, 1))

    def test_scan_counts_and_verification_filter(self):
        scan = [{"Severity": "Critical", "Auto-fixable?": "Yes", "verification": {"status": "resolved"}, "ID": "V1", "Title": "x", "File": "a", "CWE": "CWE-89"}, {"Severity": "Low", "ID": "V2", "Title": "y", "File": "b", "CWE": "", "verification": None}]
        k = call("appsecLogic.js", f"M.scanKpis({json.dumps(scan)})")
        self.assertEqual((k["total"], k["Critical"], k["autoFixable"], k["verified"], k["unverified"]), (2, 1, 1, 1, 1))
        self.assertEqual(call("appsecLogic.js", f'M.scanFilter({json.dumps(scan)},{{verified:"none"}}).map(f=>f.ID)'), ["V2"])
        self.assertEqual(call("appsecLogic.js", f'M.scanFilter({json.dumps(scan)},{{verified:"resolved"}}).map(f=>f.ID)'), ["V1"])
        self.assertEqual(call("appsecLogic.js", f'M.scanFilter({json.dumps(scan)},{{category:"Injection"}}).map(f=>f.ID)'), ["V1"])


@unittest.skipUnless(NODE, "node is not installed")
class RunConsoleLogicTests(unittest.TestCase):
    def test_spend_cap_must_be_a_plain_positive_number_within_the_ceiling(self):
        self.assertEqual(call("appsecLogic.js", 'M.validateBudget("2.00")'), {"ok": True, "value": 2, "text": "2.00"})
        for bad in ("", "abc", "0", "501", "-1", "1e3", "2 dollars"):
            self.assertFalse(call("appsecLogic.js", f"M.validateBudget({json.dumps(bad)}).ok"), bad)
        self.assertTrue(call("appsecLogic.js", 'M.validateBudget("500").ok'))
        self.assertTrue(call("appsecLogic.js", 'M.validateBudget("50", 100).ok'))
        self.assertFalse(call("appsecLogic.js", 'M.validateBudget("150", 100).ok'))

    def test_target_folder_rules_match_the_server(self):
        self.assertTrue(call("appsecLogic.js", 'M.validateTargetPath("vulnerable-demo-app").ok'))
        for bad in ("", "a b", "../x", "-x", "C:/x", "a\\\\b", "x" * 301):
            self.assertFalse(call("appsecLogic.js", f"M.validateTargetPath({json.dumps(bad)}).ok"), bad)

    def test_command_preview_and_steps(self):
        self.assertEqual(call("appsecLogic.js", 'M.runCommandPreview("scan",{path:"x",fix:true,budget:"2"})'), "python cli/quanta.py scan x --fix --max-budget-usd 2")
        self.assertEqual(call("appsecLogic.js", 'M.runCommandPreview("remediate",{fix:false,budget:"1"})'), "python cli/quanta.py remediate --max-budget-usd 1")
        self.assertEqual(call("appsecLogic.js", 'M.pipelineSteps("scan",true).map(s=>s.name)'), ["vuln-scanner", "vuln-triage-reporter", "vuln-fixer"])
        self.assertEqual(call("appsecLogic.js", 'M.pipelineSteps("scan",false).length'), 2)
        self.assertEqual(call("appsecLogic.js", 'M.pipelineSteps("nope")'), [])

    def test_allowance_elapsed_and_new_entries(self):
        self.assertEqual(call("appsecLogic.js", "M.allowanceText(null)"), "No daily token limit is set for you.")
        self.assertEqual(call("appsecLogic.js", "M.allowanceText({limit:1000,used_today:400})"), "400 of 1,000 tokens used today, 600 left.")
        self.assertEqual(call("appsecLogic.js", "[M.elapsedText(5000),M.elapsedText(125000)]"), ["5s", "2m 05s"])
        e = '{timestamp:"1",pipeline:"p",command:"c"}'
        self.assertEqual(call("appsecLogic.js", f'M.newRunEntries([{e}],[{e},{{timestamp:"2",pipeline:"p",command:"c"}}]).length'), 1)


@unittest.skipUnless(NODE, "node is not installed")
class ReportLogicTests(unittest.TestCase):
    DATA = {"period": "half-yearly", "generated_at": "t", "sla": {"breached": 1, "at_risk": 2, "on_track": 3}, "kev_count": 4, "high_epss_count": 5, "remediation_total": 6, "quanta_scan_total": 7, "playbook_count": 8,
            "top_priority_findings": [{"id": "F|1", "priority": "High", "asset": "a", "title": "x|y\nz"}]}

    def test_markdown_keeps_only_the_chosen_sections_and_escapes_table_cells(self):
        md = call("appsecLogic.js", f'M.reportToMarkdown({json.dumps(self.DATA)}, ["sla","top"])')
        self.assertIn("# Quanta Half-Yearly security report", md)
        self.assertIn("- Breached: 1", md)
        self.assertNotIn("Threat intelligence", md)
        self.assertIn("| F/1 | High | a | x/y z |", md)

    def test_recipients(self):
        self.assertFalse(call("appsecLogic.js", 'M.recipientsProblems("").ok'))
        self.assertIn("bad", call("appsecLogic.js", 'M.recipientsProblems("a@b.co, bad").error'))
        self.assertEqual(call("appsecLogic.js", 'M.recipientsProblems("a@b.co;c@d.org").list'), ["a@b.co", "c@d.org"])

    def test_adding_a_subscription_keeps_the_file_and_the_empty_list_form(self):
        sub = '{id:"x",scope:"all",team:"T",cadence:"weekly",recipients:["a@b.co"]}'
        out = call("appsecLogic.js", f'M.addSubscriptionText("# keep me\\nsubscriptions: []\\n", {sub})')
        self.assertTrue(out.startswith("# keep me\nsubscriptions:\n  - id: \"x\""))
        self.assertIn('recipients: ["a@b.co"]', out)
        self.assertNotIn("[]", out)
        appended = call("appsecLogic.js", f'M.addSubscriptionText("a: 1\\n", {sub})')
        self.assertIn("subscriptions:\n  - id", appended)
        self.assertEqual(call("appsecLogic.js", 'M.uniqueSubscriptionId(["all-weekly-ops"],"all","Ops","weekly")'), "all-weekly-ops-2")

    def test_toggling_enabled_touches_only_that_subscription(self):
        text = 'subscriptions:\n  - id: "a"\n    scope: "all"\n    enabled: true\n  - id: "b"\n    enabled: true\n'
        out = call("appsecLogic.js", f"M.setSubscriptionEnabled({json.dumps(text)}, 'a', false)")
        self.assertEqual(out, text.replace('enabled: true\n  - id: "b"', 'enabled: false\n  - id: "b"'))
        self.assertIsNone(call("appsecLogic.js", f"M.setSubscriptionEnabled({json.dumps(text)}, 'zz', false)"))
        added = call("appsecLogic.js", f'M.setSubscriptionEnabled("subscriptions:\\n  - id: c\\n    scope: all\\n", "c", true)')
        self.assertIn("    enabled: true", added)

    def test_history_is_capped_and_deduplicated(self):
        self.assertEqual(call("appsecLogic.js", 'M.reportHistoryPush([{period:"weekly",template:"t",at:"1"}],{period:"weekly",template:"t",at:"1"}).length'), 1)
        self.assertEqual(call("appsecLogic.js", 'M.reportHistoryPush(Array.from({length:20},(_, i)=>({period:"p",template:"t",at:String(i)})),{period:"p",template:"t",at:"new"}).length'), 12)


@unittest.skipUnless(NODE, "node is not installed")
class PolicyStudioLogicTests(unittest.TestCase):
    YAML = "# c\nsla_days:\n  Critical: 3\n  High: 7\nkev_override:\n  enabled: true\nlist: [a, b]\n"

    def test_reader_handles_comments_nested_maps_and_flow_lists(self):
        out = call("policyLogic.js", f"M.parseYaml({json.dumps(self.YAML)}).value")
        self.assertEqual(out, {"sla_days": {"Critical": 3, "High": 7}, "kev_override": {"enabled": True}, "list": ["a", "b"]})

    def test_tabs_and_missing_sections_are_problems_not_crashes(self):
        self.assertFalse(call("policyLogic.js", 'M.validateText("").ok'))
        self.assertIn("tab", call("policyLogic.js", 'M.validateText("a:\\n\\tb: 1").problems[0].message'))
        self.assertEqual(call("policyLogic.js", f'M.validateText({json.dumps(self.YAML)},{{required:["nope"]}}).problems[0].message'), "Missing section: nope")
        self.assertTrue(call("policyLogic.js", f'M.validateText({json.dumps(self.YAML)},{{required:["sla_days"]}}).ok'))

    def test_line_diff_and_collapse(self):
        d = call("policyLogic.js", 'M.diffLines("a\\nb\\nc","a\\nB\\nc").map(x=>x.type)')
        self.assertEqual(d, ["same", "del", "add", "same"])
        self.assertEqual(call("policyLogic.js", 'M.diffStats(M.diffLines("a\\nb","a\\nc"))'), {"added": 1, "removed": 1})
        rows = call("policyLogic.js", 'M.collapseDiff(M.diffLines("1\\n2\\n3\\n4\\n5\\n6\\n7\\n8","1\\n2\\n3\\n4\\n5\\n6\\n7\\nX"),1).map(r=>r.type)')
        self.assertEqual(rows, ["gap", "same", "del", "add"])

    def test_editing_one_value_keeps_comments_and_refuses_unknown_paths(self):
        out = call("policyLogic.js", f'M.setScalar({json.dumps(self.YAML)}, ["sla_days","Critical"], 2)')
        self.assertEqual(out, self.YAML.replace("Critical: 3", "Critical: 2"))
        self.assertIsNone(call("policyLogic.js", f'M.setScalar({json.dumps(self.YAML)}, ["sla_days","Nope"], 2)'))

    def test_studio_tracks_dirty_stats_and_revert(self):
        out = run_js(f'''const st=M.makeStudio({json.dumps(self.YAML)},{{required:["sla_days"]}}); const a=st.dirty(); st.edit(["sla_days","High"],5); const b=[st.dirty(),st.stats(),st.canSave()]; st.revert();
            const c=st.dirty(); st.edit(["sla_days","High"],6); st.markSaved(st.draft); console.log(JSON.stringify([a,b,c,st.dirty(),st.saved.includes("High: 6")]));''', "policyLogic.js")
        self.assertEqual(out, [False, [True, {"added": 1, "removed": 1}, True], False, False, True])

    def test_changed_paths(self):
        self.assertEqual(call("policyLogic.js", "M.changedPaths({a:{b:1,c:2}},{a:{b:1,c:3},d:1})"), ["a.c", "d"])
        self.assertEqual(call("policyLogic.js", 'M.slugId("Hello, World!")'), "hello-world")


class RebuiltPageContractTests(unittest.TestCase):
    """The router needs `title` and `render(container)` from every page module, every page has to clean up after itself, and no page may use a blocking dialog."""

    def test_every_page_keeps_the_page_contract(self):
        for name in REBUILT_PAGES:
            src = (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")
            self.assertRegex(src, r"export const title = ", name)
            self.assertRegex(src, r"export async function render\(container", name)
            self.assertIn("onCleanup", src, f"{name} must register its cleanup")

    def test_pages_do_not_use_blocking_dialogs_or_inline_handlers(self):
        for name in REBUILT_PAGES:
            src = (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")
            for banned in ("window.confirm(", "window.prompt(", " confirm(", " prompt(", " alert(", " onclick=", "javascript:"):
                self.assertFalse(banned in src, f"{name} uses {banned}")

    def test_listeners_on_the_shared_container_are_removed_with_the_page(self):
        """The router reuses one container for every page, so a bare container.addEventListener would stay behind and fire on the next page."""
        for name in REBUILT_PAGES:
            src = (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")
            self.assertNotIn("container.addEventListener(", src, name)
            for m in re.finditer(r"\b(document|window)\.addEventListener\(\"([a-z]+)\"", src):
                self.assertRegex(src, rf"removeEventListener\(\"{m.group(2)}\"", f"{name}: {m.group(0)} is never removed")

    def test_every_api_call_exists_in_api_js(self):
        api = (JS / "api.js").read_text(encoding="utf-8")
        names = set(re.findall(r"^  ([A-Za-z0-9_]+):", api, re.M))
        for name in REBUILT_PAGES:
            src = (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")
            for call_name in re.findall(r"\bapi\.([A-Za-z0-9_]+)\(", src):
                self.assertIn(call_name, names, f"{name} calls api.{call_name}")

    def test_imports_resolve_to_real_exports(self):
        for name in REBUILT_PAGES:
            src = (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")
            for names, path in re.findall(r'import \{([^}]*)\} from "(\.\./[A-Za-z0-9_.-]+\.js)"', src):
                target = (JS / "pages" / path).resolve().read_text(encoding="utf-8")
                for item in [n.strip().split(" as ")[0] for n in names.split(",") if n.strip()]:
                    self.assertRegex(target, rf"\bexport\b[^\n]*\b{re.escape(item)}\b", f"{name} imports {item} from {path}")

    def test_stylesheet_is_linked_after_the_kit(self):
        html = (JS.parent / "index.html").read_text(encoding="utf-8")
        self.assertLess(html.index("/static/modules.css"), html.index("/static/appsec.css"))

    def test_routes_are_unchanged(self):
        app = (JS / "app.js").read_text(encoding="utf-8")
        for route in ("appsec.js", "remediate.js", "quanta-scan.js", "run.js", "reports.js", "apiSecurity.js", "devsecops.js", "exploitCriteria.js", "priorityRules.js", "remediationPolicy.js", "secureDesign.js", "threatModels.js"):
            self.assertIn(f"./pages/{route}", app)

    def test_the_code_scan_page_still_exports_the_category_function_other_code_imported(self):
        self.assertIn("export { categoryFor }", (JS / "pages" / "quanta-scan.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
