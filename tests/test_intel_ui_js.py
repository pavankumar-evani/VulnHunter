"""Pure JavaScript behind the rebuilt threat-intelligence, SOAR, graph and AI pages (intelLogic.js), run under Node: data age and source health, the unified intelligence feed
(ordering, filters, pivots), actor merging and technique overlap, zero-day and dark-web maths, honest confidence wording, the SOAR studio's validation and approval-gate rules,
run statistics, budget gauges, the Ask Quanta parse chips, the graph path finder and the generated-playbook readers. Plus a contract check that every rebuilt page keeps
`title` and `render(container)`, registers cleanup and uses no browser confirm or prompt. Skipped without Node. The DOM parts of the pages are checked in a real browser."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "js"
PAGES = JS / "pages"


def run_js(body, module="intelLogic.js"):
    uri = (JS / module).as_uri()
    script = f"import * as M from {json.dumps(uri)};\n{body}"
    proc = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


def call(expr):
    return run_js(f"console.log(JSON.stringify({expr}));")


NOW = 1_800_000_000_000
HOUR = 3_600_000
DAY = 86_400_000

REPORTS = [
    {"id": 1, "title": "APT29 and PrintNightmare", "relevance": 100, "priority": "high", "received_at": "2026-12-08T10:00:00Z", "source": "advisory",
     "extracted": {"cves": ["CVE-2021-34527"], "techniques": ["T1059.001", "T1068"], "actors": ["APT29", "Cozy Bear"], "ips": ["203.0.113.5"]}, "reasons": ["1 CVE in the report is open in your estate"]},
    {"id": 2, "title": "Gardening", "relevance": 0, "priority": "low", "received_at": "2026-12-08T12:00:00Z", "source": "blog", "extracted": {}, "reasons": []},
    {"id": 3, "title": "FIN7 and QakBot", "relevance": 55, "priority": "medium", "received_at": "2026-12-07T09:00:00Z", "source": "blog",
     "extracted": {"cves": [], "techniques": ["T1566", "T1059"], "actors": ["FIN7", "apt29"]}, "reasons": []},
]


@unittest.skipUnless(NODE, "node is not installed")
class AgeAndHealthTests(unittest.TestCase):
    def test_age_state_thresholds(self):
        r = call(f"[M.ageState({NOW - 10 * 60000}, {NOW}), M.ageState({NOW - 5 * HOUR}, {NOW}), M.ageState({NOW - 3 * DAY}, {NOW}), M.ageState(null, {NOW}), M.ageState('nonsense', {NOW})]")
        self.assertEqual([x["state"] for x in r], ["fresh", "aging", "stale", "unknown", "unknown"])
        self.assertEqual(r[0]["label"], "10 min ago")
        self.assertEqual(r[2]["label"], "3 d ago")

    def test_a_source_that_never_polled_is_never_ok(self):
        r = call(f"M.sourceHealth({{enabled: true}}, {NOW})")
        self.assertEqual(r["state"], "never")

    def test_error_off_and_stale(self):
        self.assertEqual(call(f"M.sourceHealth({{enabled: false, last_status: 'ok'}}, {NOW})")["state"], "off")
        self.assertEqual(call(f"M.sourceHealth({{enabled: true, last_status: 'error', last_error: 'boom'}}, {NOW})")["state"], "error")
        stale = call(f"M.sourceHealth({{enabled: true, last_status: 'ok', last_poll_at: {NOW - 3 * DAY}}}, {NOW})")
        self.assertEqual(stale["state"], "stale")
        self.assertIn("stale", stale["label"])

    def test_summary_counts_each_state_once(self):
        r = call(f"M.healthSummary([{{enabled:false}}, {{enabled:true}}, {{enabled:true,last_status:'ok',last_poll_at:{NOW - 60000}}}, {{enabled:true,last_error:'x'}}], {NOW})")
        self.assertEqual(r, {"total": 4, "ok": 1, "error": 1, "off": 1, "never": 1, "stale": 0})


@unittest.skipUnless(NODE, "node is not installed")
class ReportTests(unittest.TestCase):
    def test_relevance_bands(self):
        self.assertEqual(call("[M.relevanceBand(100), M.relevanceBand(70), M.relevanceBand(69), M.relevanceBand(40), M.relevanceBand(5), M.relevanceBand(null)]"),
                         ["high", "high", "medium", "medium", "low", "unknown"])

    def test_why_it_matters_uses_the_servers_reasons_first(self):
        r = call(f"M.whyMatters({json.dumps(REPORTS[0])})")
        self.assertTrue(r["matched"])
        self.assertEqual(r["headline"], "1 CVE in the report is open in your estate")
        self.assertTrue(any("actors" in f or "actor" in f for f in r["facts"]))

    def test_why_it_matters_never_claims_a_match_it_does_not_have(self):
        r = call(f"M.whyMatters({json.dumps(REPORTS[2])})")
        self.assertFalse(r["matched"])
        self.assertIn("Nothing in your estate matched yet", r["headline"])
        empty = call("M.whyMatters({extracted: {}, reasons: []})")
        self.assertEqual(empty["headline"], "The report names nothing Quanta could extract.")

    def test_technique_heat_rolls_up_to_the_parent_and_counts_once_per_report(self):
        rows = call(f"M.techniqueHeat({json.dumps(REPORTS)})")
        by = {r["id"]: r for r in rows}
        self.assertEqual(by["T1059"]["count"], 2)  # report 1 via its sub-technique, report 3 directly
        self.assertEqual(by["T1059.001"]["count"], 1)
        self.assertEqual(by["T1059"]["maxRelevance"], 100)
        self.assertEqual(rows[0]["id"], "T1059")
        self.assertEqual(rows[0]["level"], 4)

    def test_actor_mentions_match_by_name_case_insensitively(self):
        rows = call(f"M.actorMentions({json.dumps(REPORTS)})")
        apt = next(r for r in rows if r["name"].lower() == "apt29")
        self.assertEqual(sorted(apt["reports"]), [1, 3])
        self.assertEqual(apt["maxRelevance"], 100)

    def test_aliases_are_merged_only_when_the_catalog_knows_both(self):
        mentions = [{"name": "APT29", "reports": [1], "techniques": ["T1068"], "maxRelevance": 100}, {"name": "Cozy Bear", "reports": [1, 4], "techniques": ["T1059"], "maxRelevance": 90},
                    {"name": "Mystery Crew", "reports": [2], "techniques": [], "maxRelevance": 10}]
        merged = call(f"M.mergeActors({json.dumps(mentions)}, new Map([['apt29','G0016'],['cozy bear','G0016']]))")
        self.assertEqual(len(merged), 2)
        apt = merged[0]
        self.assertEqual((apt["id"], apt["aliases"], sorted(apt["reports"]), apt["techniques"]), ("G0016", ["Cozy Bear"], [1, 4], ["T1059", "T1068"]))
        self.assertIsNone(merged[1]["id"])
        # an unknown catalog changes nothing
        self.assertEqual(len(call(f"M.mergeActors({json.dumps(mentions)})")), 3)

    def test_technique_overlap_counts_parents_and_sub_techniques(self):
        r = call("M.techniqueOverlap(['T1059.001', 'T1190', 'T1566'], new Set(['T1059']), new Set(['T1190', 't1566.001']))")
        self.assertEqual(r["taggedHits"], ["T1059.001"])
        self.assertEqual(r["reportedHits"], ["T1190", "T1566"])
        self.assertTrue(r["any"])
        none = call("M.techniqueOverlap(['T1003'], new Set(['T1059']), new Set())")
        self.assertFalse(none["any"])


@unittest.skipUnless(NODE, "node is not installed")
class FeedTests(unittest.TestCase):
    ZERO = [{"cve": "CVE-2026-1", "vendor": "Microsoft", "product": "Exchange", "date_added": "2026-12-08", "ransomware": True, "matched_on": ["exchange"], "seen_in": ["asset A"]}]
    CVD = [{"id": "CVD-1", "title": "Bug in Log4j", "published": "2026-12-01", "cves": ["CVE-2021-44228"], "finding_ids": ["FIND-1"], "match_basis": ["cve"], "url": "https://example.org/1"}]
    KEV = [{"id": "FIND-9", "cve": "CVE-2021-34527", "title": "PrintNightmare", "score": 88, "priority": "Critical", "first_seen": "2026-11-01", "asset": {"name": "WIN-DC01"}}]

    def feed(self):
        return f"M.buildFeed({{reports: {json.dumps(REPORTS)}, zeroDays: {json.dumps(self.ZERO)}, cvd: {json.dumps(self.CVD)}, kev: {json.dumps(self.KEV)}}})"

    def test_one_feed_of_four_kinds_newest_first(self):
        items = call(self.feed())
        self.assertEqual([i["kind"] for i in items], ["report", "report", "zero-day", "report", "cvd", "kev"])  # 12:00, 10:00, 00:00 on the 8th, then the 7th
        self.assertEqual(items[0]["id"], 2)

    def test_sort_by_relevance_puts_unscored_last(self):
        items = call(f"M.sortFeed({self.feed()}, 'relevance')")
        self.assertEqual(items[0]["score"], 100)
        self.assertEqual([i["score"] for i in items], sorted([i["score"] for i in items], reverse=True))
        unscored = call("M.sortFeed([{key:'a',score:null,ts:5},{key:'b',score:1,ts:1}], 'relevance').map(i=>i.key)")
        self.assertEqual(unscored, ["b", "a"])

    def test_filters(self):
        self.assertEqual(call(f"M.filterFeed({self.feed()}, {{kinds: ['cvd']}}).map(i => i.key)"), ["cvd:CVD-1"])
        self.assertEqual(call(f"M.filterFeed({self.feed()}, {{cve: 'cve-2021-34527'}}).map(i => i.kind)").count("kev"), 1)
        keys = call(f"M.filterFeed({self.feed()}, {{technique: 'T1059'}}).map(i => i.key)")
        self.assertEqual(sorted(keys), ["report:1", "report:3"])
        self.assertEqual(call(f"M.filterFeed({self.feed()}, {{minScore: 90}}).length"), 2)  # the 100 report and the ransomware zero-day at 90
        self.assertEqual(call(f"M.filterFeed({self.feed()}, {{q: 'gardening'}}).length"), 1)

    def test_counts(self):
        self.assertEqual(call(f"M.feedCounts({self.feed()})"), {"all": 6, "report": 3, "zero-day": 1, "cvd": 1, "kev": 1})

    def test_tokens_and_pivots(self):
        kinds = call("['CVE-2021-44228','T1059.001','203.0.113.5','evil.example.net','APT29','44d88612fea8a8f36de82e1278abb02f','https://x.example/a'].map(v => M.classifyToken(v).kind)")
        self.assertEqual(kinds[:3], ["cve", "technique", "ip"])
        self.assertEqual(kinds[3], "domain")
        self.assertEqual(kinds[5], "hash")
        self.assertEqual(kinds[6], "url")
        links = call("M.pivotLinks('CVE-2021-44228').links.map(l => l.href)")
        self.assertTrue(any(h.startswith("/queue?q=CVE-2021-44228") for h in links))
        self.assertTrue(any(h.startswith("/zero-day-watch?cve=") for h in links))
        tech = call("M.pivotLinks('t1059.001').links.map(l => l.href)")
        self.assertTrue(any(h.startswith("/hunting?technique=T1059.001") for h in tech))


@unittest.skipUnless(NODE, "node is not installed")
class MonitorTests(unittest.TestCase):
    def test_zero_day_window(self):
        r = call("M.zeroDayWindow({items: [{ransomware: true, due_date: '2000-01-01'}, {ransomware: false, due_date: '2999-01-01'}, {}], catalog_entries_in_window: 46, already_tracked: 0})")
        self.assertEqual(r, {"matches": 3, "ransomware": 1, "overdue": 1, "entries": 46, "tracked": 0})
        self.assertIsNone(call("M.zeroDayWindow({items: []})")["entries"])

    def test_due_state(self):
        self.assertEqual(call(f"M.dueState('2026-12-01', {NOW})")["state"], "overdue")
        self.assertEqual(call("M.dueState(null)")["state"], "none")
        self.assertEqual(call(f"M.dueState({NOW + 3 * DAY}, {NOW})")["state"], "open")

    def test_hit_summary_counts_only_new_critical(self):
        r = call("M.hitSummary([{status:'new',severity:'Critical'},{status:'reviewing',severity:'Critical'},{status:'new',severity:'Low'}])")
        self.assertEqual((r["total"], r["new"], r["critical"]), (3, 2, 1))

    def test_split_lines(self):
        self.assertEqual(call("M.splitLines(' a \\n\\n b\\n')"), ["a", "b"])

    def test_confidence_wording_follows_the_sample_size(self):
        self.assertEqual(call("M.sampleConfidence(5).level"), "low")
        self.assertEqual(call("M.sampleConfidence(100).level"), "medium")
        r = call("M.sampleConfidence(9542)")
        self.assertEqual(r["level"], "ok")
        self.assertIn("9,542", r["label"])
        self.assertEqual(call("M.sampleConfidence(null).level"), "low")

    def test_model_cards_never_claim_a_supervised_model(self):
        cards = call("M.modelCards({anomalies: {total_assets: 20, anomalies: [1,2]}, clusters: {total_findings: 500, clusters: [1,2,3]}})")
        self.assertEqual([c["id"] for c in cards], ["anomaly", "cluster", "similar"])
        self.assertEqual(cards[0]["conf"]["level"], "low")
        self.assertEqual(cards[1]["conf"]["level"], "ok")
        self.assertTrue(all("Unsupervised" in c["limits"] or "modelling choice" in c["limits"] or "wording" in c["limits"] for c in cards))

    def test_anomaly_severity_and_fraction(self):
        self.assertEqual(call("[M.anomalySeverity(-0.2), M.anomalySeverity(-0.1), M.anomalySeverity(-0.01), M.anomalySeverity(null)]"), ["strong", "moderate", "borderline", "unknown"])
        self.assertEqual(call("M.anomalyFraction(-1)"), 1)
        self.assertEqual(call("M.anomalyFraction(null)"), 0)

    def test_filter_anomalies(self):
        rows = [{"name": "web-1", "type": "linux", "groupLabel": "Servers", "owner": "a@x", "reasons": ["many KEV"]}, {"name": "db-1", "type": "windows", "groupLabel": "Servers", "reasons": []}]
        self.assertEqual(call(f"M.filterAnomalies({json.dumps(rows)}, {{unowned: true}}).map(r => r.name)"), ["db-1"])
        self.assertEqual(call(f"M.filterAnomalies({json.dumps(rows)}, {{q: 'kev'}}).map(r => r.name)"), ["web-1"])


CATALOG = {"policy": {"max_steps": 6}, "step_types": {}, "actions": {"isolate-host": {"destructive": True, "allowed": True}, "create-ticket": {"destructive": False, "allowed": True}, "block-ip": {"destructive": True, "allowed": False}}}


@unittest.skipUnless(NODE, "node is not installed")
class PlaybookStudioTests(unittest.TestCase):
    def check(self, draft):
        return call(f"M.validatePlaybook({json.dumps(draft)}, {json.dumps(CATALOG)})")

    def test_a_valid_playbook(self):
        v = self.check({"name": "x", "trigger": {"mode": "manual"}, "steps": [{"type": "investigate", "params": {}}, {"type": "add-note", "params": {"text": "hi"}}]})
        self.assertTrue(v["valid"])
        self.assertEqual(v["errors"], 0)

    def test_name_and_steps_are_required(self):
        v = self.check({"name": " ", "steps": []})
        self.assertFalse(v["valid"])
        texts = [m["text"] for m in v["messages"]]
        self.assertIn("Give the playbook a name.", texts)
        self.assertIn("A playbook needs at least one step.", texts)

    def test_a_destructive_action_needs_an_approval_step_before_it(self):
        bad = self.check({"name": "x", "steps": [{"type": "response-action", "params": {"action": "isolate-host", "target": "{asset}"}}]})
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["messages"][0]["step"], 1)
        good = self.check({"name": "x", "steps": [{"type": "request-approval", "params": {"message": "ok?"}}, {"type": "response-action", "params": {"action": "isolate-host", "target": "{asset}"}}]})
        self.assertTrue(good["valid"])
        late = self.check({"name": "x", "steps": [{"type": "response-action", "params": {"action": "isolate-host", "target": "{asset}"}}, {"type": "request-approval", "params": {}}]})
        self.assertFalse(late["valid"])

    def test_policy_can_forbid_an_action(self):
        v = self.check({"name": "x", "steps": [{"type": "request-approval", "params": {}}, {"type": "response-action", "params": {"action": "block-ip", "target": "{first_ip}"}}]})
        self.assertFalse(v["valid"])
        self.assertTrue(any("Policy does not allow" in m["text"] for m in v["messages"]))

    def test_an_automatic_playbook_stays_local(self):
        v = self.check({"name": "x", "trigger": {"mode": "on-alert"}, "steps": [{"type": "investigate", "params": {"siem": True}}, {"type": "request-approval", "params": {}},
                                                                                {"type": "request-approval", "params": {}}, {"type": "response-action", "params": {"action": "isolate-host", "target": "x"}}]})
        self.assertFalse(v["valid"])
        self.assertGreaterEqual(v["errors"], 2)
        ok = self.check({"name": "x", "trigger": {"mode": "on-alert"}, "steps": [{"type": "response-action", "params": {"action": "create-ticket", "target": "{title}"}}]})
        self.assertTrue(ok["valid"])

    def test_step_limits_and_missing_parameters(self):
        v = self.check({"name": "x", "steps": [{"type": "add-note", "params": {}}] * 7})
        self.assertTrue(any("At most 6 steps" in m["text"] for m in v["messages"]))
        v = self.check({"name": "x", "steps": [{"type": "notify", "params": {"channel": "email", "text": "t"}}, {"type": "update-alert", "params": {}}, {"type": "investigate", "params": {}, "when": {"path": "", "op": "eq"}}]})
        self.assertEqual([m["step"] for m in v["messages"] if m["level"] == "error"], [1, 2, 3])

    def test_gate_roles_for_the_canvas(self):
        steps = [{"type": "investigate"}, {"type": "response-action", "params": {"action": "isolate-host"}}, {"type": "request-approval"}, {"type": "response-action", "params": {"action": "isolate-host"}}, {"type": "response-action", "params": {"action": "create-ticket"}}]
        roles = call(f"M.stepGates({json.dumps(steps)}, {json.dumps(CATALOG)}).map(g => g.role)")
        self.assertEqual(roles, ["none", "exposed", "gate", "covered", "safe"])
        s = call(f"M.playbookSummary({{steps: {json.dumps(steps)}}}, {json.dumps(CATALOG)})")
        self.assertEqual((s["steps"], s["gates"], s["exposed"], s["changes"]), (5, 1, 1, 2))


@unittest.skipUnless(NODE, "node is not installed")
class RunTests(unittest.TestCase):
    RUNS = [{"id": 1, "status": "completed", "dry_run": True, "playbook_id": 1, "playbook_name": "Triage", "started_by": "a@x", "alert_id": 7},
            {"id": 2, "status": "failed", "dry_run": False, "playbook_id": 2, "playbook_name": "Contain", "started_by": "b@x", "alert_id": 8},
            {"id": 3, "status": "waiting-approval", "dry_run": False, "playbook_id": 2, "playbook_name": "Contain", "started_by": "a@x", "alert_id": 9}]

    def test_stats(self):
        r = call(f"M.runStats({json.dumps(self.RUNS)})")
        self.assertEqual((r["total"], r["completed"], r["failed"], r["waiting"], r["dry"]), (3, 1, 1, 1, 1))
        self.assertEqual(r["successRate"], 0.5)
        self.assertIsNone(call("M.runStats([]).successRate"))

    def test_filters(self):
        self.assertEqual(call(f"M.filterRuns({json.dumps(self.RUNS)}, {{dry: 'dry'}}).map(r => r.id)"), [1])
        self.assertEqual(call(f"M.filterRuns({json.dumps(self.RUNS)}, {{dry: 'real'}}).map(r => r.id)"), [2, 3])
        self.assertEqual(call(f"M.filterRuns({json.dumps(self.RUNS)}, {{playbook: 2, status: 'failed'}}).map(r => r.id)"), [2])
        self.assertEqual(call(f"M.filterRuns({json.dumps(self.RUNS)}, {{q: '#9'}}).map(r => r.id)"), [3])

    def test_timeline_offsets_and_tones(self):
        run = {"started_at": "2026-12-08T10:00:00Z", "log": [{"step": 1, "type": "investigate", "status": "ok", "at": "2026-12-08T10:00:01Z", "detail": "d"}, {"step": 2, "type": "request-approval", "status": "waiting", "at": "2026-12-08T10:00:05Z"},
                                                           {"step": 3, "type": "notify", "status": "failed", "at": "bad date"}]}
        tl = call(f"M.runTimeline({json.dumps(run)})")
        self.assertEqual([t["offsetSeconds"] for t in tl], [1, 5, None])
        self.assertEqual([t["tone"] for t in tl], ["good", "warn", "bad"])
        self.assertEqual(call("M.nextPendingStep({log: [1, 2]}, 4)"), 3)
        self.assertIsNone(call("M.nextPendingStep({log: [1, 2]}, 2)"))


@unittest.skipUnless(NODE, "node is not installed")
class AiUsageTests(unittest.TestCase):
    def test_budget_gauge_tones(self):
        self.assertEqual(call("M.budgetGauge({used_pct: 10, projected_pct: 40, alert_pct: 80})")["tone"], "good")
        self.assertEqual(call("M.budgetGauge({used_pct: 10, projected_pct: 150, alert_pct: 80})")["tone"], "warn")
        self.assertTrue(call("M.budgetGauge({used_pct: 10, projected_pct: 150})")["willExceed"])
        self.assertEqual(call("M.budgetGauge({used_pct: 100, state: 'exceeded'})")["tone"], "bad")
        self.assertEqual(call("M.budgetGauge({used_pct: 500, projected_pct: 900})")["used"], 150)

    def test_share_and_unit_prices_never_guess(self):
        rows = call("M.share([{tokens: 30}, {tokens: 70}])")
        self.assertEqual([r["share"] for r in rows], [0.3, 0.7])
        self.assertEqual(call("M.share([{tokens: 0}])")[0]["share"], 0)
        self.assertAlmostEqual(call("M.costPer({cost_usd: 5, tokens: 1000000})"), 0.005)
        self.assertIsNone(call("M.costPer({cost_usd: 5, tokens: 1000000, requests_with_unknown_cost: 2})"))
        self.assertIsNone(call("M.costPer({cost_usd: null, tokens: 5})"))

    def test_cache_savings_and_formatting(self):
        self.assertEqual(call("M.cacheSavings({cache_read_tokens: 25, input_tokens: 100})"), {"tokens": 25, "pct": 25})
        self.assertIsNone(call("M.cacheSavings({cache_read_tokens: 25, input_tokens: 0})"))
        self.assertEqual(call("[M.fmtCompact(950), M.fmtCompact(8_900_000), M.fmtCompact(1_200_000_000), M.fmtCompact(null)]"), ["950", "8.9M", "1.2B", "-"])

    def test_flagged_days_and_period_change(self):
        days = call("M.anomalousDays([{date: 'a'}, {date: 'b'}], [{date: 'b'}])")
        self.assertEqual([d["flagged"] for d in days], [False, True])
        daily = [{"tokens": 10}] * 7 + [{"tokens": 20}] * 7
        d = call(f"M.periodDelta({json.dumps(daily)}, 'tokens')")
        self.assertEqual((d["previous"], d["current"], d["change"]), (70, 140, 1))
        self.assertIsNone(call("M.periodDelta([{tokens: 1}], 'tokens')"))

    def test_moving_average_length_matches_the_series(self):
        self.assertEqual(len(call("M.movingAverage([1,2,3,4,5,6,7,8,9], 7)")), 9)


@unittest.skipUnless(NODE, "node is not installed")
class AskQuantaTests(unittest.TestCase):
    def test_parse_chips_flatten_the_structured_query(self):
        q = {"intent": "findings.list", "params": {"filters": {"severity": ["Critical"], "kev": True, "sla": "breached"}, "mode": "count"}, "matched": ["severity", "sla"]}
        chips = call(f"M.queryChips({json.dumps(q)})")
        by = {c["label"]: c["value"] for c in chips}
        self.assertEqual(by["Intent"], "findings.list")
        self.assertEqual((by["severity"], by["kev"], by["sla"], by["mode"]), ("Critical", "true", "breached", "count"))
        self.assertEqual(by["matched"], "severity, sla")
        self.assertFalse(any("[object Object]" in c["value"] for c in chips))

    def test_chips_skip_empty_values_and_survive_a_missing_query(self):
        self.assertEqual(call("M.queryChips({intent: 'x', params: {filters: {team: null, owner: ''}, tags: []}})"), [{"key": "intent", "label": "Intent", "value": "x"}])
        self.assertEqual(call("M.queryChips(null)"), [])

    def test_history_dedupes_ignoring_case_and_is_capped(self):
        h = call("M.pushHistory([{q: 'a'}, {q: 'B'}], {q: 'b', at: 't', kind: 'k', summary: 's'})")
        self.assertEqual([x["q"] for x in h], ["b", "a"])
        self.assertEqual(len(call("M.pushHistory(Array.from({length: 30}, (_, i) => ({q: 'q' + i})), {q: 'new'}, 5)")), 5)
        self.assertEqual(call("M.pushHistory([{q: 'a'}], {q: '  '})"), [{"q": "a"}])

    def test_csv_neutralises_spreadsheet_formulas(self):
        out = call("M.rowsToCsv(['a', 'b'], [{a: '=1+1', b: 'x,\"y\"'}, {a: 'ok', b: null}])")
        lines = out.split("\r\n")
        self.assertEqual(lines[0], "a,b")
        self.assertEqual(lines[1], "'=1+1,\"x,\"\"y\"\"\"")
        self.assertEqual(lines[2], "ok,")


GRAPH = {"nodes": [{"id": "a", "label": "Alpha alert", "kind": "alert"}, {"id": "h", "label": "web-01", "kind": "host"}, {"id": "b", "label": "Beta alert", "kind": "alert"}, {"id": "z", "label": "Island", "kind": "host"}],
         "edges": [{"source": "a", "target": "h"}, {"source": "b", "target": "h"}]}


@unittest.skipUnless(NODE, "node is not installed")
class GraphTests(unittest.TestCase):
    def test_shortest_path_ignores_edge_direction(self):
        self.assertEqual(call(f"M.findPath({json.dumps(GRAPH)}, 'a', 'b')"), ["a", "h", "b"])
        self.assertEqual(call(f"M.findPath({json.dumps(GRAPH)}, 'b', 'a')"), ["b", "h", "a"])

    def test_no_route_between_clusters_or_to_a_missing_node(self):
        self.assertIsNone(call(f"M.findPath({json.dumps(GRAPH)}, 'a', 'z')"))
        self.assertIsNone(call(f"M.findPath({json.dumps(GRAPH)}, 'a', 'nope')"))
        self.assertIsNone(call("M.findPath(null, 'a', 'b')"))

    def test_highlight_has_one_edge_per_hop(self):
        self.assertEqual(call("M.pathHighlight(['a', 'h', 'b'])"), {"nodes": ["a", "h", "b"], "edges": [{"source": "a", "target": "h"}, {"source": "h", "target": "b"}]})

    def test_node_search_and_counts(self):
        self.assertEqual([n["id"] for n in call(f"M.searchNodes({json.dumps(GRAPH)}, 'ALERT')")], ["a", "b"])
        self.assertEqual(call(f"M.searchNodes({json.dumps(GRAPH)}, '')"), [])
        self.assertEqual(len(call(f"M.searchNodes({json.dumps(GRAPH)}, 'a', 1)")), 1)
        c = call(f"M.graphCounts({json.dumps(GRAPH)})")
        self.assertEqual((c["nodes"], c["edges"]), (4, 2))
        self.assertIsNone(call("M.graphCounts({nodes: [{id: 'a'}], edges: []})")["density"])


PLAYBOOK = """# Finding: FIND-1 - PrintNightmare
# Risk tier: needs-change-approval
# Rollback: re-enable the spooler
---
- name: Fix PrintNightmare
  hosts: "{{ target }}"
  pre_tasks:
    - name: Check the spooler
      ansible.builtin.debug: {msg: x}
  tasks:
    - name: Install the update
      ansible.builtin.win_updates: {}
  post_tasks:
    - name: Verify
      ansible.builtin.debug: {msg: y}
"""


@unittest.skipUnless(NODE, "node is not installed")
class GeneratedPlaybookTests(unittest.TestCase):
    def test_header_comments_become_fields(self):
        r = call(f"M.playbookHeader({json.dumps(PLAYBOOK)})")
        self.assertEqual(r["fields"]["finding"], "FIND-1 - PrintNightmare")
        self.assertEqual(r["fields"]["rollback"], "re-enable the spooler")
        self.assertEqual(r["fields"]["risk tier"], "needs-change-approval")

    def test_task_outline_groups_by_section(self):
        tasks = call(f"M.taskOutline({json.dumps(PLAYBOOK)})")
        self.assertEqual([(t["section"], t["name"]) for t in tasks], [("pre_tasks", "Check the spooler"), ("tasks", "Install the update"), ("post_tasks", "Verify")])
        self.assertEqual(tasks[0]["play"], "Fix PrintNightmare")

    def test_lint_groups_tolerates_nothing(self):
        self.assertEqual(call("M.lintGroups(null)"), {"passed": False, "errors": [], "warnings": []})


@unittest.skipUnless(NODE, "node is not installed")
class SocTableTests(unittest.TestCase):
    def test_formatters_say_na_for_no_data(self):
        self.assertEqual(call("[M.fmtMinutes(null), M.fmtMinutes(30), M.fmtMinutes(180), M.fmtPct(null), M.fmtPct(0.456)]"), ["n/a", "30 min", "3.0 h", "n/a", "46%"])
        self.assertEqual(call("[M.metricTone('compliance', 0.95), M.metricTone('compliance', 0.5), M.metricTone('fp', 0.2), M.metricTone('fp', 0.9), M.metricTone('x', null)]"), ["good", "bad", "good", "bad", "neutral"])

    def test_boards(self):
        tiers = call("M.tierBoard([{metrics: {tier: 'noisy'}}, {metrics: {tier: 'low_volume'}}]).map(c => [c.tier, c.rules.length])")
        self.assertIn(["noisy", 1], tiers)
        self.assertIn(["low_volume", 1], tiers)
        self.assertIn(["critical_noise", 0], tiers)  # the four headline tiers always show, even empty
        stages = call("M.usecaseBoard([{status: 'Proposed'}, {status: 'weird'}]).map(c => [c.stage, c.items.length])")
        self.assertEqual(stages[0], ["proposed", 1])
        self.assertEqual(stages[-1], ["other", 1])


@unittest.skipUnless(NODE, "node is not installed")
class PageContractTests(unittest.TestCase):
    """Every rebuilt page keeps the page contract and registers cleanup. socMore.js and huntingMore.js are embedded in /soc and /hunting, so they have no title of their own."""
    FULL = ["threatIntel", "zeroDay", "darkweb", "mlInsights", "soar", "playbookDetail", "graphs", "aiAssist", "aiUsage", "askQuanta"]
    EMBEDDED = ["socMore", "huntingMore"]

    def text(self, name):
        return (PAGES / f"{name}.js").read_text(encoding="utf-8")

    def test_full_pages_export_title_and_render(self):
        for name in self.FULL:
            src = self.text(name)
            self.assertRegex(src, r"export (const title|function title)", name)
            self.assertRegex(src, r"export async function render\(container", name)

    def test_embedded_pages_export_render_with_options(self):
        for name in self.EMBEDDED:
            self.assertRegex(self.text(name), r"export async function render\(container, \{", name)

    def test_every_page_registers_cleanup(self):
        for name in self.FULL + self.EMBEDDED:
            src = self.text(name)
            self.assertTrue(re.search(r"onCleanup\(|autoRefresh\(|pageKeys\(|pageActions\(", src), f"{name} registers no cleanup")

    def test_no_browser_dialogs(self):
        bad = re.compile(r"window\.(confirm|prompt|alert)\s*\(|(?<![\w.$\s])(confirm|prompt)\(")
        for name in self.FULL + self.EMBEDDED + ["intelKit"]:
            path = PAGES / f"{name}.js" if name != "intelKit" else JS / "intelKit.js"
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                self.assertIsNone(bad.search(line), f"{path.name}:{n} uses a browser dialog")

    def test_threat_intel_keeps_the_report_sources_panel(self):
        src = self.text("threatIntel")
        self.assertIn('import { mountReportSources } from "../reportSources.js"', src)
        self.assertIn("mountReportSources(", src)

    def test_every_api_call_a_page_makes_exists_in_api_js(self):
        api = (JS / "api.js").read_text(encoding="utf-8")
        defined = set(re.findall(r"^\s{2}(\w+):", api, re.M))
        for name in self.FULL + self.EMBEDDED:
            for call_name in set(re.findall(r"\bapi\.(\w+)\(", self.text(name))):
                self.assertIn(call_name, defined, f"{name}.js calls api.{call_name}, which api.js does not define")

    def test_all_touched_scripts_parse(self):
        for path in [JS / "intelLogic.js", JS / "intelKit.js", JS / "graphView.js"] + [PAGES / f"{n}.js" for n in self.FULL + self.EMBEDDED]:
            proc = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, f"{path.name}: {proc.stderr}")

    def test_plain_message_drops_the_api_instruction(self):
        # intelKit imports the DOM kit, so the function is checked on its source text instead of being imported.
        src = (JS / "intelKit.js").read_text(encoding="utf-8")
        m = re.search(r"export function plainMessage\(msg\) \{ return (.*?); \}", src)
        self.assertIsNotNone(m)
        out = subprocess.run([NODE, "-e", f"const plainMessage = (msg) => {m.group(1)}; console.log(JSON.stringify(plainMessage('Would fetch the feed. Send confirm=true to proceed.')));"], capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(out.stdout), "Would fetch the feed.")


if __name__ == "__main__":
    unittest.main()
