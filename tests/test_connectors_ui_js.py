"""Pure JavaScript behind the rebuilt connector pages (connectorLogic.js, connectorSpecs.js), run under Node, plus structural checks on every connector page: it keeps `title`
and `render(container)`, registers cleanup, never uses window.confirm/prompt, and never writes a credential into browser storage or a URL. Skipped without Node.
The DOM parts are checked in a real browser."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "js"
PAGES = JS / "pages"
CONNECTOR_PAGES = ["tenable", "qualys", "openvas", "prismacloud", "cortexXsiam", "infoblox", "axonius", "activeDirectory", "cmdbConnector", "xdr", "jira", "servicenow", "splunk", "adaptors"]
SHARED = ["connectorKit.js", "connectorFlows.js", "connectorLogic.js", "connectorSpecs.js"]


def run_js(body, module="connectorLogic.js"):
    uri = (JS / module).as_uri()
    script = f"import * as M from {json.dumps(uri)};\nimport * as SP from {json.dumps((JS / 'connectorSpecs.js').as_uri())};\n{body}"
    proc = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


def call(expr):
    return run_js(f"console.log(JSON.stringify({expr}));")


@unittest.skipUnless(NODE, "node is not installed")
class SpecCompletenessTests(unittest.TestCase):
    def test_every_spec_has_the_guided_content(self):
        specs = run_js("console.log(JSON.stringify(SP.SPECS));")
        self.assertEqual(len(specs), 13)
        for key, s in specs.items():
            for field in ("label", "vendor", "path", "kind", "summary", "needs", "where", "grant", "reads", "writes", "writesWhat", "next", "limits"):
                self.assertTrue(s.get(field), f"{key} is missing {field}")
            for field in ("needs", "where", "grant", "reads", "next"):
                self.assertIsInstance(s[field], list, f"{key}.{field}")

    def test_interactive_specs_name_their_api_calls_and_fields(self):
        specs = run_js("console.log(JSON.stringify(SP.SPECS));")
        api = (JS / "api.js").read_text(encoding="utf-8")
        for key, s in specs.items():
            if s["kind"] in ("pull", "scan"):
                self.assertTrue(s["fields"], key)
                for call_name in s["api"].values():
                    self.assertIn(f"{call_name}:", api, f"{key} uses api.{call_name} which does not exist")
            if s["kind"] == "push":
                for call_name in s["api"].values():
                    self.assertIn(f"{call_name}:", api)

    def test_secret_fields_are_password_inputs_and_never_previewed(self):
        specs = run_js("console.log(JSON.stringify(SP.SPECS));")
        for key, s in specs.items():
            for f in s["fields"]:
                if f["secret"]:
                    self.assertEqual(f["type"], "password", f"{key}.{f['name']}")
                    self.assertFalse(f["preview"], f"{key}.{f['name']} must never be previewed")
        names = {f["name"] for s in specs.values() for f in s["fields"] if f["secret"]}
        for expected in ("secret_key", "password", "api_token", "hec_token", "api_secret", "bind_password"):
            self.assertIn(expected, names)

    def test_field_names_match_what_the_routes_accept(self):
        app = (JS.parent.parent / "app.py").read_text(encoding="utf-8")
        specs = run_js("console.log(JSON.stringify(SP.SPECS));")
        bodies = {"tenable": "TenableFetchBody", "qualys": "QualysFetchBody", "prismacloud": "PrismaCloudFetchBody", "cortexXsiam": "CortexXsiamFetchBody", "infoblox": "InfobloxFetchBody",
                  "axonius": "AxoniusFetchBody", "activeDirectory": "ActiveDirectoryFetchBody", "jira": "JiraSendBody", "servicenow": "ServiceNowSendBody", "splunk": "SplunkSendBody"}
        for key, cls in bodies.items():
            block = re.search(rf"class {cls}\(.*?\):\n(.*?)\n\n", app, re.S).group(1)
            declared = set(re.findall(r"^\s{4}(\w+):", block, re.M))
            for f in specs[key]["fields"]:
                self.assertIn(f["name"], declared, f"{key}: {f['name']} is not a field of {cls}")

    def test_specs_resolve_by_connection_type(self):
        self.assertEqual(run_js('console.log(JSON.stringify(SP.specByType("cortex-xsiam").key));'), "cortexXsiam")
        self.assertIsNone(run_js('console.log(JSON.stringify(SP.specByType("nope")));'))

    def test_connection_types_exist_in_the_server_registry(self):
        reg = (JS.parent.parent.parent / "remediation" / "connections" / "registry.py").read_text(encoding="utf-8")
        specs = run_js("console.log(JSON.stringify(SP.SPECS));")
        for key, s in specs.items():
            if s["connType"]:
                self.assertIn(f'"{s["connType"]}": {{', reg, f"{key} -> {s['connType']}")

    def test_the_verification_statement_is_honest_and_present(self):
        v = run_js("console.log(JSON.stringify(SP.VERIFICATION));")
        self.assertIn("never been run against a live", v["statement"])
        self.assertIn("unit-tested", v["statement"])


@unittest.skipUnless(NODE, "node is not installed")
class ErrorExplanationTests(unittest.TestCase):
    def explain(self, key, msg):
        return run_js(f"console.log(JSON.stringify(M.explainError(SP.SPECS[{json.dumps(key)}], {json.dumps(msg)})));")

    def test_auth_failure_is_explained_with_fixes(self):
        x = self.explain("jira", "Jira connection failed: 401 Client Error: Unauthorized")
        self.assertIn("rejected", x["title"].lower())
        self.assertGreaterEqual(len(x["fix"]), 1)

    def test_vendor_specific_wins_over_generic(self):
        x = self.explain("tenable", "Tenable connection failed: 401 Unauthorized")
        self.assertEqual(x["title"], "Tenable rejected the key pair")

    def test_forbidden_timeout_dns_tls_refused_unsafe(self):
        cases = {"403 Forbidden": "forbidden", "Read timed out. (read timeout=15)": "timeout", "getaddrinfo failed": "dns",
                 "SSLError certificate verify failed": "tls", "Connection refused": "refused", "host resolves to a private address": "unsafe", "429 Too Many Requests": "rate"}
        for msg, want in cases.items():
            self.assertEqual(self.explain("axonius", msg)["id"], want, msg)

    def test_unknown_error_still_gets_a_next_step(self):
        x = self.explain("axonius", "something nobody anticipated")
        self.assertEqual(x["id"], "unknown")
        self.assertTrue(x["fix"])
        self.assertEqual(x["raw"], "something nobody anticipated")

    def test_ended_session_is_not_reported_as_a_missing_field(self):
        for msg in ("Login required", "Administrator access required"):
            self.assertEqual(self.explain("tenable", msg)["id"], "session", msg)

    def test_empty_message_does_not_throw(self):
        self.assertEqual(call("M.explainError(SP.SPECS.jira, null).id"), "unknown")


@unittest.skipUnless(NODE, "node is not installed")
class FormAndPlanTests(unittest.TestCase):
    def test_missing_required_fields_by_label(self):
        self.assertEqual(call('M.missingFields(SP.SPECS.qualys, {platform_url:"", username:"a", password:""})'), ["Platform API URL", "Password"])
        self.assertEqual(call('M.missingFields(SP.SPECS.qualys, {platform_url:"https://x", username:"a", password:""}, {onlyPreview:true})'), [])
        self.assertEqual(call('M.missingFields(SP.SPECS.activeDirectory, {server:"dc", base_dn:"DC=a", bind_dn:"", bind_password:"", use_ssl:false})'), [])

    def test_openvas_needs_a_host_or_a_socket(self):
        miss = call('M.missingFields(SP.SPECS.openvas, {hostname:"", socket_path:"", username:"u", password:"p"})')
        self.assertEqual(miss, ["GVM host or socket path"])
        self.assertEqual(call('M.missingFields(SP.SPECS.openvas, {hostname:"", socket_path:"/run/x", username:"u", password:"p"})'), [])

    def test_preview_body_never_contains_a_secret(self):
        body = call('M.previewBody(SP.SPECS.jira, {base_url:"https://a.atlassian.net", email:"me@x", api_token:"SECRET-TOKEN-1", project_key:"SEC", issue_type:"Bug"})')
        self.assertEqual(body, {"confirm": False, "base_url": "https://a.atlassian.net", "project_key": "SEC", "issue_type": "Bug"})
        self.assertNotIn("SECRET", json.dumps(body))
        for key in ("tenable", "qualys", "splunk", "activeDirectory", "openvas"):
            out = run_js(f'console.log(JSON.stringify(M.previewBody(SP.SPECS.{key}, Object.fromEntries(SP.SPECS.{key}.fields.map(f => [f.name, "X-" + f.name])))));')
            for name in (f["name"] for f in run_js(f"console.log(JSON.stringify(SP.SPECS.{key}.fields));") if f["secret"]):
                self.assertNotIn(name, out, f"{key} leaks {name} into a preview")

    def test_redaction_removes_secret_values_from_text(self):
        self.assertEqual(call('M.redact("login with hunter22pass failed: hunter22pass", ["hunter22pass"])'), "login with [hidden] failed: [hidden]")
        self.assertEqual(call('M.redact("short ab ok", ["ab"])'), "short ab ok")  # too short to be a credential: never mangle ordinary text
        self.assertEqual(call("M.redact(null, [])"), "")

    def test_secret_values_lists_only_filled_secret_fields(self):
        self.assertEqual(call('M.secretValues(SP.SPECS.tenable, {access_key:"AKIA1234", secret_key:"S3CRET99"})'), ["AKIA1234", "S3CRET99"])
        self.assertEqual(call('M.secretValues(SP.SPECS.infoblox, {grid_master:"gm.example.com", username:"admin", password:""})'), [])

    def test_plan_echoes_hosts_but_not_credentials(self):
        plan = call('M.describePlan(SP.SPECS.qualys, {platform_url:"https://qualysapi.qualys.com", username:"alice", password:"pw-secret-1"})')
        text = json.dumps(plan)
        self.assertIn("https://qualysapi.qualys.com", text)
        self.assertNotIn("pw-secret-1", text)
        self.assertNotIn("alice", text)
        self.assertEqual(plan["writes"], "remediation/live-data/qualys_export.csv")
        self.assertTrue(plan["will_not"])

    def test_push_plan_counts_and_notes_the_scope_of_a_send(self):
        plan = call('M.describePushPlan(SP.SPECS.jira, {}, [{finding_id:"F1"},{finding_id:"F2"}], {matching:1, would_send:1, already_pushed:0})')
        self.assertEqual(plan["count"], 2)
        self.assertIn("2 findings", plan["headline"])
        self.assertIn("every current finding", plan["note"])
        self.assertEqual(plan["scheduled"]["would_send"], 1)
        self.assertIn("1 finding ", call('M.describePushPlan(SP.SPECS.jira, {}, [{finding_id:"F1"}]).headline') + " ")


@unittest.skipUnless(NODE, "node is not installed")
class RunLogTests(unittest.TestCase):
    def test_log_is_capped_and_ordered(self):
        out = run_js("let log=[]; for (let i=0;i<5;i++) log=M.appendLog(log,{t:i*1000,text:'e'+i},3); console.log(JSON.stringify(log.map(e=>e.text)));")
        self.assertEqual(out, ["e2", "e3", "e4"])

    def test_log_text_has_a_clock_and_level(self):
        text = call('M.logToText([{t:Date.UTC(2026,0,1,9,5,7), level:"error", text:"boom"}])')
        self.assertIn("09:05:07 UTC", text)
        self.assertIn("ERROR", text)
        self.assertIn("boom", text)

    def test_elapsed_labels(self):
        self.assertEqual(call("[M.elapsedLabel(420), M.elapsedLabel(2500), M.elapsedLabel(125000)]"), ["420 ms", "2.5 s", "2 min 5 s"])


@unittest.skipUnless(NODE, "node is not installed")
class ResultSummaryTests(unittest.TestCase):
    def test_csv_fetch_summary(self):
        s = call('M.summariseFetch(SP.SPECS.tenable, {preview_only:false, count:42, written_to:"remediation/live-data/tenable_export.csv"}, 3200)')
        self.assertEqual([t["label"] for t in s["tiles"]], ["Records", "Written to", "Took"])
        self.assertEqual(s["tiles"][0]["value"], 42)
        self.assertEqual(s["tiles"][2]["value"], "3.2 s")

    def test_empty_fetch_says_so(self):
        s = call('M.summariseFetch(SP.SPECS.tenable, {preview_only:false, count:0, written_to:"x"}, 0)')
        self.assertTrue(s["notes"])
        self.assertEqual(s["tiles"][0]["tone"], "warn")

    def test_asset_fetch_gets_drilldown_tables(self):
        r = {"preview_only": False, "matched": [{"asset_name": "a", "ip": "1.1.1.1", "mac": None}], "unmatched": [{"asset_name": "b", "ip": "2.2.2.2", "mac": None}], "skipped": [{"asset_name": "c", "reason": "No ip or mac to reconcile"}]}
        s = run_js(f"console.log(JSON.stringify(M.summariseFetch(SP.SPECS.infoblox, {json.dumps(r)}, 0)));")
        self.assertEqual([t["id"] for t in s["tables"]], ["matched", "unmatched", "skipped"])
        self.assertEqual(s["tiles"][0]["value"], 3)

    def test_preview_only_result_and_none(self):
        self.assertEqual(call('M.summariseFetch(SP.SPECS.tenable, {preview_only:true, message:"Check confirm"}).kind'), "preview")
        self.assertEqual(call("M.summariseFetch(SP.SPECS.tenable, null).kind"), "none")

    def test_sync_message_parsing_for_the_stored_connection_panel(self):
        p = call('M.parseSyncMessage("Simulation: Fetched 12 finding(s): 3 new, 9 updated, 2 no longer reported; skipped 4 informational/invalid row(s). Threat intel (KEV, EPSS) refreshed.")')
        self.assertTrue(p["simulated"])
        self.assertEqual((p["fetched"], p["added"], p["updated"], p["removed"], p["skipped"]), (12, 3, 9, 2, 4))
        a = call('M.parseSyncMessage("Fetched 10 asset(s): 6 matched an existing asset, 3 stored for when a finding appears, 1 skipped.")')
        self.assertEqual((a["fetched"], a["matched"], a["stored"], a["skipped"]), (10, 6, 3, 1))
        t = call('M.parseSyncMessage("5 matching finding(s): 4 sent, 1 failed; 2 ticket state(s) updated from Jira Cloud.")')
        self.assertEqual((t["matching"], t["sent"], t["failed"]), (5, 4, 1))
        self.assertIsNone(t["fetched"])

    def test_sync_tiles_only_show_numbers_that_exist(self):
        tiles = call('M.syncTiles({last_message:"Fetched 12 finding(s): 3 new, 9 updated."})')
        self.assertEqual([t["label"] for t in tiles], ["Fetched", "New", "Updated"])
        self.assertEqual(call("M.syncTiles({last_message:null})"), [])
        self.assertEqual(call("M.syncTiles(null)"), [])


@unittest.skipUnless(NODE, "node is not installed")
class StoredConnectionTests(unittest.TestCase):
    CONNS = [{"id": 1, "name": "B", "type": "tenable", "enabled": True}, {"id": 2, "name": "A", "type": "tenable", "enabled": False}, {"id": 3, "name": "Q", "type": "qualys", "enabled": True}]

    def test_connections_of_a_type_enabled_first(self):
        out = run_js(f"console.log(JSON.stringify(M.connectionsOfType({json.dumps(self.CONNS)}, 'tenable').map(c=>c.id)));")
        self.assertEqual(out, [1, 2])
        self.assertEqual(call("M.connectionsOfType(null, 'x')"), [])

    def test_data_age_and_schedule_labels(self):
        self.assertEqual(call('M.dataAgeMs({last_run_at:"2026-01-01T00:00:00Z"}, Date.parse("2026-01-01T00:10:00Z"))'), 600000)
        self.assertIsNone(call("M.dataAgeMs({}, 1)"))
        self.assertEqual(call("[M.scheduleLabel(0), M.scheduleLabel(60), M.scheduleLabel(45)]"), ["Manual only", "Hourly", "Every 45 minutes"])

    def test_sync_poll_states(self):
        started = 1_700_000_000_000
        iso = "new Date(1700000005000).toISOString()"
        old = "new Date(1699990000000).toISOString()"
        self.assertEqual(call(f'M.pollSync({{last_status:"running"}}, {started})'), "running")
        self.assertEqual(call(f'M.pollSync({{last_status:"ok", last_run_at:{old}}}, {started})'), "waiting")
        self.assertEqual(call(f'M.pollSync({{last_status:"ok", last_run_at:{iso}}}, {started})'), "done")
        self.assertEqual(call(f'M.pollSync({{last_status:"error", last_run_at:{iso}}}, {started})'), "failed")
        self.assertEqual(call(f"M.pollSync(null, {started})"), "gone")

    def test_steps_progress(self):
        s = call('M.stepStates({opened:true, test:null, ran:false})')
        self.assertEqual(s, {"need": "done", "find": "done", "grant": "done", "test": "current", "run": "todo"})
        self.assertEqual(call('M.stepStates({opened:true, test:"fail", ran:false}).test'), "failed")
        self.assertEqual(call('M.stepStates({opened:true, test:"pass", ran:true}).run'), "done")
        self.assertEqual([x["label"] for x in call('M.stepsFor("push")')][-2:], ["Dry run", "Send"])


@unittest.skipUnless(NODE, "node is not installed")
class PushRuleTests(unittest.TestCase):
    def test_defaults_match_the_server(self):
        self.assertEqual(call("M.normaliseRule({})"), {"min_severity": "High", "kev_only": False, "min_epss": None, "max_per_run": 50})
        self.assertEqual(call('M.normaliseRule({min_severity:"Nope", kev_only:"true", min_epss:"0.3", max_per_run:"10"})'), {"min_severity": "High", "kev_only": True, "min_epss": 0.3, "max_per_run": 10})

    def test_validation(self):
        self.assertEqual(call("M.validateRule(M.normaliseRule({}))"), [])
        self.assertTrue(call('M.validateRule(M.normaliseRule({min_epss:"2"}))'))
        self.assertTrue(call('M.validateRule(M.normaliseRule({max_per_run:"0"}))'))
        self.assertTrue(call('M.validateRule(M.normaliseRule({max_per_run:"1.5"}))'))
        self.assertTrue(call('M.validateRule(M.normaliseRule({max_per_run:"501"}))'))

    def test_rule_round_trips_through_stored_values(self):
        self.assertEqual(call('M.ruleToValues(M.normaliseRule({min_severity:"Critical", kev_only:true, min_epss:0.5, max_per_run:20}))'),
                         {"min_severity": "Critical", "kev_only": True, "min_epss": "0.5", "max_per_run": "20"})
        self.assertEqual(call("M.ruleToValues(M.normaliseRule({})).min_epss"), "")

    def test_sentence_and_change_detection(self):
        self.assertEqual(call('M.ruleSentence(M.normaliseRule({min_severity:"Medium", kev_only:true, min_epss:0.4, max_per_run:5}))'),
                         "Findings that are Medium or higher, on the CISA KEV list, EPSS at least 0.4; at most 5 per run.")
        self.assertFalse(call('M.ruleChanged({min_severity:"High"}, {})'))
        self.assertTrue(call('M.ruleChanged({min_severity:"Low"}, {})'))

    def test_query_string_for_the_preview_route(self):
        q = call('M.ruleQuery(M.normaliseRule({min_severity:"Low", kev_only:true, min_epss:0.2, max_per_run:7}), 3)')
        self.assertEqual(sorted(q.split("&")), sorted(["min_severity=Low", "kev_only=true", "max_per_run=7", "min_epss=0.2", "connection_id=3"]))
        self.assertNotIn("min_epss", call("M.ruleQuery(M.normaliseRule({}))"))

    def test_rule_matching_agrees_with_the_server_rule(self):
        findings = [{"severity": "Critical", "kev": {"listed": True}, "epss": {"score": 0.9}}, {"severity": "Medium", "kev": None, "epss": {"score": 0.1}}, {"severity": "High", "kev": {"listed": False}, "epss": None}]
        out = run_js(f"const f={json.dumps(findings)}; const r=M.normaliseRule({{min_severity:'High'}}); console.log(JSON.stringify(f.map(x=>M.ruleMatches(x,r))));")
        self.assertEqual(out, [True, False, True])
        kev = run_js(f"const f={json.dumps(findings)}; const r=M.normaliseRule({{min_severity:'Low', kev_only:true}}); console.log(JSON.stringify(f.map(x=>M.ruleMatches(x,r))));")
        self.assertEqual(kev, [True, False, False])


@unittest.skipUnless(NODE, "node is not installed")
class PayloadAndLinkTests(unittest.TestCase):
    def test_payload_rows_for_each_system(self):
        jira = call('M.payloadRow("jira", {finding_id:"F1", body:{fields:{summary:"S", issuetype:{name:"Bug"}, labels:["quanta-F1","sec"]}}})')
        self.assertEqual(jira, {"finding_id": "F1", "summary": "S", "detail": "Bug", "extra": "quanta-F1, sec"})
        snow = call('M.payloadRow("servicenow", {finding_id:"F1", body:{short_description:"D", urgency:"1", impact:"2"}})')
        self.assertEqual((snow["summary"], snow["detail"], snow["extra"]), ("D", "1", "2"))
        spl = call('M.payloadRow("splunk", {finding_id:"F1", body:{event:{title:"T", severity:"High"}, sourcetype:"quanta:finding"}})')
        self.assertEqual((spl["summary"], spl["detail"], spl["extra"]), ("T", "High", "quanta:finding / (HEC default)"))
        self.assertEqual(call('M.payloadRow("jira", {finding_id:"F9"}).summary'), "")

    def test_send_results(self):
        rows = call('[{finding_id:"F1",status:"created",issue_key:"SEC-1"},{finding_id:"F2",status:"already_existed",incident_number:"INC1"},{finding_id:"F3",status:"error",error:"boom"}].map(M.resultRow)')
        self.assertEqual([r["ref"] for r in rows], ["SEC-1", "INC1", ""])
        s = call('M.sendSummary([{status:"created"},{status:"sent"},{status:"already_existed"},{status:"error"}])')
        self.assertEqual(s, {"total": 4, "created": 2, "existing": 1, "error": 1})

    LINKS = [{"finding_id": "F1", "state": "open", "external_ref": "SEC-1", "title": "Log4j"}, {"finding_id": "F2", "state": "resolved", "external_ref": "SEC-2", "title": "TLS"},
             {"finding_id": "F3", "state": None, "external_ref": None, "last_error": "403", "title": "Kernel"}, {"finding_id": "F4", "state": "weird", "external_ref": "SEC-4"}]

    def test_link_states_and_stats(self):
        out = run_js(f"console.log(JSON.stringify(M.linkStats({json.dumps(self.LINKS)})));")
        self.assertEqual(out, {"total": 4, "open": 1, "in_progress": 0, "blocked": 0, "resolved": 1, "error": 1, "unknown": 1})

    def test_link_filtering(self):
        ids = lambda opts: run_js(f"console.log(JSON.stringify(M.filterLinks({json.dumps(self.LINKS)}, {opts}).map(l=>l.finding_id)));")  # noqa: E731
        self.assertEqual(ids("{state:'open'}"), ["F1"])
        self.assertEqual(ids("{state:'error'}"), ["F3"])
        self.assertEqual(ids("{q:'sec-2'}"), ["F2"])
        self.assertEqual(ids("{q:'kernel', state:'error'}"), ["F3"])
        self.assertEqual(ids("{}"), ["F1", "F2", "F3", "F4"])


@unittest.skipUnless(NODE, "node is not installed")
class GalleryTests(unittest.TestCase):
    ITEMS = [
        {"key": "a", "label": "Tenable.io", "category": "Vulnerability Scanners", "status": "live", "kind": "pull", "vendor": "Tenable", "connType": "tenable", "blurb": "scanner"},
        {"key": "b", "label": "Jira Cloud", "category": "Ticketing / SOAR", "status": "live", "kind": "push", "vendor": "Atlassian", "connType": "jira", "blurb": "tickets"},
        {"key": "c", "label": "Snyk", "category": "Application Security Testing (SAST/SCA)", "status": "reference", "kind": "reference", "vendor": "Snyk", "connType": None, "blurb": "sca"},
        {"key": "d", "label": "Qualys VMDR", "category": "Vulnerability Scanners", "status": "live", "kind": "pull", "vendor": "Qualys", "connType": "qualys", "blurb": "scanner"},
    ]
    CONNS = [{"type": "tenable", "enabled": True, "last_status": "ok"}, {"type": "jira", "enabled": True, "last_status": "error"}, {"type": "qualys", "enabled": False, "last_status": None}]

    def status(self, idx):
        return run_js(f"console.log(JSON.stringify(M.galleryStatus({json.dumps(self.ITEMS[idx])}, {json.dumps(self.CONNS)})));")

    def test_status_of_each_card(self):
        self.assertEqual([self.status(i) for i in range(4)], ["connected", "failing", "reference", "stored"])
        self.assertEqual(call('M.galleryStatus({status:"live", connType:"tenable"}, [])'), "available")
        self.assertEqual(call('M.galleryStatus({status:"live", connType:null}, [])'), "available")

    def test_search_and_filters_combine(self):
        def hits(opts):
            return run_js(f"const st = (i) => M.galleryStatus(i, {json.dumps(self.CONNS)}); console.log(JSON.stringify(M.filterGallery({json.dumps(self.ITEMS)}, {opts}, st).map(i=>i.key)));")
        self.assertEqual(hits("{q:'scanner'}"), ["a", "d"])
        self.assertEqual(hits("{q:'atlassian'}"), ["b"])
        self.assertEqual(hits("{kind:'push'}"), ["b"])
        self.assertEqual(hits("{status:'failing'}"), ["b"])
        self.assertEqual(hits("{category:'Vulnerability Scanners', status:'connected'}"), ["a"])
        self.assertEqual(hits("{vendor:'Snyk'}"), ["c"])
        self.assertEqual(hits("{q:'nothing matches this'}"), [])
        self.assertEqual(hits("{}"), ["a", "b", "c", "d"])

    def test_facets_count_values(self):
        f = run_js(f"console.log(JSON.stringify(M.galleryFacets({json.dumps(self.ITEMS)})));")
        self.assertEqual(f["category"][0], ["Vulnerability Scanners", 2])
        self.assertEqual(dict(f["kind"])["pull"], 2)

    def test_gallery_state_lives_in_the_url(self):
        st = call('M.parseGalleryState("?q=scan&kind=push&status=failing&vendor=Tenable&category=Ticketing")')
        self.assertEqual(st, {"q": "scan", "kind": "push", "status": "failing", "vendor": "Tenable", "category": "Ticketing"})
        self.assertEqual(call('M.galleryStateToSearch(M.parseGalleryState("?kind=push&q=a"))'), "?q=a&kind=push")
        self.assertEqual(call('M.galleryStateToSearch(M.parseGalleryState(""))'), "")

    def test_the_real_catalog_is_enriched_with_vendor_kind_and_path(self):
        out = run_js(
            f"import {{ CONNECTORS }} from {json.dumps((JS / 'adaptorCatalog.js').as_uri())};"
            "const items = M.enrichCatalog(CONNECTORS, SP.SPECS); console.log(JSON.stringify({n: items.length, live: items.filter(i=>i.status==='live').map(i=>[i.key,i.kind,i.path,i.connType]), vendors: [...new Set(items.map(i=>i.vendor))].length, blank: items.filter(i=>!i.vendor).length}));")
        self.assertEqual(out["blank"], 0)
        self.assertGreater(out["vendors"], 20)
        live = {k: [kind, path, ct] for k, kind, path, ct in out["live"]}
        self.assertEqual(live["tenable"], ["pull", "/tenable", "tenable"])
        self.assertEqual(live["cortex-xsiam"], ["pull", "/cortex-xsiam", "cortex-xsiam"])
        self.assertEqual(live["cmdb-import"], ["file", "/cmdb-connector", None])
        self.assertEqual(live["jira"][0], "push")
        self.assertEqual(live["openvas"][0], "scan")

    def test_vendor_guessing(self):
        self.assertEqual(call('["AWS Security Hub","Microsoft Sentinel","Palo Alto Panorama","Black Duck (Synopsys)","Wiz","Recorded Future"].map(l => M.vendorOf({label:l}))'),
                         ["AWS", "Microsoft", "Palo Alto Networks", "Synopsys", "Wiz", "Recorded Future"])


@unittest.skipUnless(NODE, "node is not installed")
class StorageSafetyTests(unittest.TestCase):
    def test_only_two_ui_preference_keys_are_allowed(self):
        self.assertEqual(call("M.SAFE_STORAGE_KEYS"), ["quanta.connectors.guide", "quanta.connectors.view"])
        self.assertTrue(call('M.isSafeStorageKey("quanta.connectors.view")'))
        self.assertFalse(call('M.isSafeStorageKey("api_token")'))


@unittest.skipUnless(NODE, "node is not installed")
class PageStructureTests(unittest.TestCase):
    def source(self, name):
        return (PAGES / f"{name}.js").read_text(encoding="utf-8")

    def test_every_page_parses_and_keeps_title_and_render(self):
        for name in CONNECTOR_PAGES:
            path = PAGES / f"{name}.js"
            self.assertTrue(path.exists(), name)
            check = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, f"{name}: {check.stderr}")
            src = self.source(name)
            self.assertRegex(src, r"export const title = ", name)
            self.assertRegex(src, r"export async function render\(container", name)
            mod = run_js(f"import * as P from {json.dumps(path.as_uri())}; console.log(JSON.stringify([typeof P.title, typeof P.render]));", "connectorLogic.js")
            self.assertEqual(mod, ["string", "function"], name)

    def test_shared_files_parse(self):
        for name in SHARED + ["api.js", "app.js"]:
            check = subprocess.run([NODE, "--check", str(JS / name)], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, f"{name}: {check.stderr}")

    def test_pages_register_cleanup_directly_or_through_the_kit(self):
        kit = (JS / "connectorKit.js").read_text(encoding="utf-8")
        flows = (JS / "connectorFlows.js").read_text(encoding="utf-8")
        self.assertIn("onCleanup(", kit)
        self.assertIn("onCleanup(", flows)
        for name in CONNECTOR_PAGES:
            src = self.source(name)
            self.assertTrue("onCleanup(" in src or "connectorFlows.js" in src, f"{name} registers no cleanup")

    def test_nothing_uses_native_dialogs(self):
        for src_path in [PAGES / f"{n}.js" for n in CONNECTOR_PAGES] + [JS / n for n in SHARED]:
            src = src_path.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"\bwindow\.(confirm|prompt|alert)\b", src_path.name)
            self.assertNotRegex(src, r"(?<![\w.])(confirm|prompt|alert)\(", src_path.name)

    def test_credentials_never_reach_storage_or_the_address_bar(self):
        files = [PAGES / f"{n}.js" for n in CONNECTOR_PAGES] + [JS / n for n in SHARED]
        for src_path in files:
            src = src_path.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"sessionStorage", src_path.name)
            self.assertNotRegex(src, r"indexedDB|document\.cookie", src_path.name)
            for m in re.finditer(r"(?:localStorage\.\w+|readJson|writeJson)\(\s*([^,)]+)", src):
                arg = m.group(1).strip()
                self.assertTrue(arg in ('"quanta.connectors.guide"', '"quanta.connectors.view"'), f"{src_path.name}: unexpected storage key {arg}")
            # no secret or credential field name next to a URL, history or storage call
            self.assertNotRegex(src, r"(history\.(push|replace)State|replaceSearch|location\.(href|search|hash))[^\n]*(password|secret|token|api_key)", src_path.name)

    def test_secret_inputs_have_no_value_and_are_cleared(self):
        kit = (JS / "connectorKit.js").read_text(encoding="utf-8")
        self.assertIn("clearSecrets", kit)
        self.assertIn('autocomplete="${fld.secret ? "new-password" : "off"}"', kit)
        self.assertIn("onCleanup(() => api_.clearSecrets())", kit)
        flows = (JS / "connectorFlows.js").read_text(encoding="utf-8")
        self.assertGreaterEqual(flows.count("form.clearSecrets()"), 4)

    def test_actions_are_confirm_gated(self):
        flows = (JS / "connectorFlows.js").read_text(encoding="utf-8")
        for needle in ("api[spec.api.fetch](form.body({ confirm: true }))", "api[spec.api.send](form.body({ confirm: true }))", "confirm: true });"):
            self.assertIn(needle, flows)
        self.assertGreaterEqual(flows.count("K.confirmRun("), 4)
        cmdb = self.source("cmdbConnector")
        self.assertIn("confirmRun(", cmdb)

    def test_gallery_and_pages_register_palette_actions(self):
        self.assertIn("pageActions(", self.source("adaptors"))
        self.assertIn("paletteFor(", (JS / "connectorFlows.js").read_text(encoding="utf-8"))

    def test_stylesheet_is_linked_additively(self):
        html = (JS.parent / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/static/connectors.css"', html)
        self.assertTrue((JS.parent / "connectors.css").exists())

    def test_cmdb_page_has_a_route(self):
        self.assertIn("/cmdb-connector", (JS / "app.js").read_text(encoding="utf-8"))

    def test_the_verification_badge_is_on_every_connector_shell(self):
        kit = (JS / "connectorKit.js").read_text(encoding="utf-8")
        self.assertIn("verifyBadge(spec)", kit)
        self.assertIn("never run against a live account", kit)


if __name__ == "__main__":
    unittest.main()
