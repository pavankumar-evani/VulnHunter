"""Pure JavaScript behind the rebuilt administration, account and help pages and the application shell (adminLogic.js, shellLogic.js, the sign-in redirect rule), run under
Node, plus static checks on every rebuilt page module: it keeps `title` and `render(container)`, uses the page cleanup contract, and never calls the browser's blocking
window.confirm / window.prompt / alert. Skipped without Node. The DOM parts of the pages and the shell are checked in a real browser."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "js"

PAGES = ["adminSettings", "usersTeams", "iam", "support", "faq", "profile", "notificationSettings", "inbox", "login", "logout"]


def run_js(body, module):
    uri = (JS / module).as_uri()
    script = f"import * as M from {json.dumps(uri)};\n{body}"
    proc = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


def call(module, expr):
    return run_js(f"console.log(JSON.stringify({expr}));", module)


USERS = [
    {"email": "a@x.io", "name": "Ann Admin", "role": "admin", "team": None},
    {"email": "b@x.io", "name": "Bob", "role": "user", "team": "Web"},
    {"email": "c@x.io", "name": "Cy", "role": "user", "team": None},
    {"email": "d@x.io", "name": "Di", "role": "admin", "team": "Data"},
]


@unittest.skipUnless(NODE, "node is not installed")
class PeopleLogic(unittest.TestCase):
    def test_facets_count_roles_and_teams(self):
        f = call("adminLogic.js", f"M.peopleFacets({json.dumps(USERS)})")
        self.assertEqual(f["roles"], {"admin": 2, "user": 2})
        self.assertEqual(f["teams"]["(no team)"], 2)
        self.assertEqual(f["teams"]["Web"], 1)

    def test_filter_by_role_team_and_text(self):
        names = lambda q: [u["email"] for u in call("adminLogic.js", f"M.filterPeople({json.dumps(USERS)}, {json.dumps(q)})")]  # noqa: E731
        self.assertEqual(names({"role": "admin"}), ["a@x.io", "d@x.io"])
        self.assertEqual(names({"team": "(no team)"}), ["a@x.io", "c@x.io"])
        self.assertEqual(names({"q": "BOB"}), ["b@x.io"])
        self.assertEqual(names({"role": "user", "team": "Web", "q": "b@"}), ["b@x.io"])

    def test_effective_access_for_admin_user_and_team(self):
        admin = call("adminLogic.js", 'M.effectiveAccess({email:"a",role:"admin",team:null})')
        self.assertEqual(admin["cannot"], [])
        self.assertTrue(admin["scope"].startswith("Organisation-wide"))
        scoped = call("adminLogic.js", 'M.effectiveAccess({email:"b",role:"user",team:"Web"})')
        self.assertIn('Team "Web"', scoped["scope"])
        self.assertTrue(scoped["cannot"])
        self.assertTrue(any("administration" in x.lower() for x in scoped["cannot"]))
        unscoped = call("adminLogic.js", 'M.effectiveAccess({email:"c",role:"user",team:null})')
        self.assertIn("no team", unscoped["scope"])

    def test_bulk_plan_guards_self_and_last_admin(self):
        plan = call("adminLogic.js", f'M.planBulk({json.dumps(USERS)}, ["a@x.io","d@x.io","b@x.io"], "role", "user", "a@x.io")')
        self.assertEqual([a["email"] for a in plan["apply"]], ["d@x.io"])
        reasons = {s["email"]: s["reason"] for s in plan["skip"]}
        self.assertIn("yourself", reasons["a@x.io"])
        self.assertIn("Already", reasons["b@x.io"])

    def test_bulk_plan_never_removes_the_last_administrator(self):
        users = [{"email": "a@x.io", "name": "A", "role": "admin", "team": None}, {"email": "b@x.io", "name": "B", "role": "user", "team": None}]
        plan = call("adminLogic.js", f'M.planBulk({json.dumps(users)}, ["a@x.io"], "role", "user", "someone@else.io")')
        self.assertEqual(plan["apply"], [])
        self.assertIn("no administrator", plan["skip"][0]["reason"])

    def test_bulk_team_set_and_clear(self):
        plan = call("adminLogic.js", f'M.planBulk({json.dumps(USERS)}, ["b@x.io","c@x.io"], "team", "", "a@x.io")')
        self.assertEqual([a["email"] for a in plan["apply"]], ["b@x.io"])
        plan = call("adminLogic.js", f'M.planBulk({json.dumps(USERS)}, ["b@x.io","c@x.io"], "team", "Web", "a@x.io")')
        self.assertEqual([a["email"] for a in plan["apply"]], ["c@x.io"])

    def test_invite_validation(self):
        errs = call("adminLogic.js", f'M.validateInvite({{email:"nope",name:"",password:"short",role:"root"}}, {json.dumps(USERS)})')
        self.assertEqual(sorted(errs), ["email", "name", "password", "role"])
        dup = call("adminLogic.js", f'M.validateInvite({{email:"B@x.io",name:"B",password:"longenough1",role:"user"}}, {json.dumps(USERS)})')
        self.assertEqual(list(dup), ["email"])
        self.assertEqual(call("adminLogic.js", 'M.validateInvite({email:"n@x.io",name:"N",password:"longenough1",role:"user"}, [])'), {})

    def test_generated_password_has_every_character_class(self):
        pw = run_js('let s=7; const r=(n)=>{ s=(s*1103515245+12345)%2147483648; return s%n; }; console.log(JSON.stringify(M.generatePassword(r)));', "adminLogic.js")
        self.assertEqual(len(pw), 16)
        self.assertTrue(re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw) and re.search(r"\d", pw) and re.search(r"[^A-Za-z0-9]", pw))
        self.assertNotRegex(pw, r"[0Ol1I]")

    def test_password_strength_ladder(self):
        s = lambda p: call("adminLogic.js", f"M.passwordStrength({json.dumps(p)})")["label"]  # noqa: E731
        self.assertEqual(s("abc"), "Too short")
        self.assertEqual(s("abcdefgh"), "Weak")
        self.assertEqual(s("Abcdefgh1234!x"), "Strong")


@unittest.skipUnless(NODE, "node is not installed")
class SettingsLogic(unittest.TestCase):
    def test_search_finds_by_label_keyword_and_variable_name(self):
        ids = lambda q: [s["id"] for s in call("adminLogic.js", f"M.searchSettings(M.SETTINGS_INDEX, {json.dumps(q)})")]  # noqa: E731
        self.assertIn("smtp", ids("SMTP_HOST"))
        self.assertIn("limit", ids("tokens quota"))
        self.assertEqual(ids("zzzz-nothing"), [])
        self.assertEqual(len(ids("")), len(call("adminLogic.js", "M.SETTINGS_INDEX")))

    def test_every_setting_belongs_to_a_known_group(self):
        out = call("adminLogic.js", "({groups: M.SETTING_GROUPS.map(g=>g.id), used: [...new Set(M.SETTINGS_INDEX.map(s=>s.group))]})")
        self.assertTrue(set(out["used"]) <= set(out["groups"]))

    def test_environment_settings_never_carry_a_value(self):
        for s in call("adminLogic.js", "M.SETTINGS_INDEX"):
            if s["kind"] == "readonly" and s.get("env"):
                self.assertRegex(s["env"], r"^[A-Z_]+(, [A-Z_]+)*$")

    def test_diff_governance(self):
        before = {"default_model": "sonnet", "daily_token_limit_per_user": None, "per_user_overrides": {"a@x.io": 1000, "b@x.io": 5}}
        after = {"default_model": "opus", "daily_token_limit_per_user": 50000, "per_user_overrides": {"a@x.io": 2000, "c@x.io": 9}}
        d = call("adminLogic.js", f"M.diffGovernance({json.dumps(before)}, {json.dumps(after)})")
        fields = {x["field"]: (x["from"], x["to"]) for x in d}
        self.assertEqual(fields["AI model"], ("sonnet", "opus"))
        self.assertEqual(fields["Default daily token limit"], ("unset", "50,000"))
        self.assertEqual(fields["Override for a@x.io"], ("1,000", "2,000"))
        self.assertEqual(fields["Override for b@x.io"], ("5", "removed"))
        self.assertEqual(fields["Override for c@x.io"], ("none", "9"))
        self.assertEqual(call("adminLogic.js", f"M.diffGovernance({json.dumps(before)}, {json.dumps(before)})"), [])

    def test_uptime_format(self):
        self.assertEqual(call("adminLogic.js", "M.formatUptime(59)"), "0m 59s")
        self.assertEqual(call("adminLogic.js", "M.formatUptime(3700)"), "1h 1m")
        self.assertEqual(call("adminLogic.js", "M.formatUptime(90000)"), "1d 1h")


ALERTS = """# comment
subscriptions:
  - id: "crit-web"
    alert_type: "critical"
    scope: "all"
    team: "Web"
    recipients: ["a@x.io", "b@x.io"]
    enabled: true
  - id: "zd"
    alert_type: "zero_day"
    scope: "all"
    team: ""
    recipients: ["c@x.io"]
    enabled: false
"""


@unittest.skipUnless(NODE, "node is not installed")
class NotificationMatrix(unittest.TestCase):
    def test_parse_reads_documented_shape(self):
        subs = call("adminLogic.js", f"M.parseSubscriptions({json.dumps(ALERTS)})")
        self.assertEqual([s["id"] for s in subs], ["crit-web", "zd"])
        self.assertEqual(subs[0]["recipients"], ["a@x.io", "b@x.io"])
        self.assertTrue(subs[0]["enabled"])
        self.assertFalse(subs[1]["enabled"])

    def test_empty_and_commented_files_have_no_subscriptions(self):
        self.assertEqual(call("adminLogic.js", 'M.parseSubscriptions("# only comments\\nsubscriptions: []\\n")'), [])
        self.assertEqual(call("adminLogic.js", 'M.parseSubscriptions("")'), [])

    def test_matrix_counts_enabled_email_subscriptions_per_event(self):
        m = call("adminLogic.js", f"M.notificationMatrix({{alertText: {json.dumps(ALERTS)}, reportText: 'subscriptions: []', smtp: false}})")
        by = {r["id"]: r for r in m}
        self.assertTrue(by["critical"]["email"]["on"])
        self.assertEqual(by["critical"]["email"]["recipients"], ["a@x.io", "b@x.io"])
        self.assertIn("SMTP is not configured", by["critical"]["email"]["note"])
        self.assertFalse(by["zero_day"]["email"]["on"])
        self.assertEqual(by["zero_day"]["email"]["note"], "All disabled")
        self.assertFalse(by["threat_intel"]["email"]["on"])
        self.assertTrue(by["critical"]["inapp"]["on"])
        self.assertFalse(by["report"]["inapp"]["on"])

    def test_append_into_empty_file_keeps_comments_and_parses_back(self):
        text = "# header comment\nsubscriptions: []\n"
        new = call("adminLogic.js", f'M.appendSubscription({json.dumps(text)}, {{id:"x-1",alert_type:"critical",scope:"all",team:"Web",recipients:["a@x.io"]}}, "alert")')
        self.assertTrue(new.startswith("# header comment\nsubscriptions:\n  - id"))
        back = call("adminLogic.js", f"M.parseSubscriptions({json.dumps(new)})")
        self.assertEqual(back[0]["id"], "x-1")
        self.assertEqual(back[0]["alert_type"], "critical")
        self.assertTrue(back[0]["enabled"])

    def test_append_to_existing_list_and_report_uses_cadence(self):
        new = call("adminLogic.js", f'M.appendSubscription({json.dumps(ALERTS)}, {{id:"n",scope:"sca",team:"",cadence:"monthly",recipients:["z@x.io"]}}, "report")')
        self.assertIn('cadence: "monthly"', new)
        self.assertEqual(len(call("adminLogic.js", f"M.parseSubscriptions({json.dumps(new)})")), 3)

    def test_toggle_changes_only_that_block(self):
        new = call("adminLogic.js", f'M.setSubscriptionEnabled({json.dumps(ALERTS)}, "zd", true)')
        subs = call("adminLogic.js", f"M.parseSubscriptions({json.dumps(new)})")
        self.assertTrue(subs[1]["enabled"] and subs[0]["enabled"])
        self.assertEqual(new.count("enabled: true"), 2)
        self.assertTrue(new.startswith("# comment"))
        self.assertEqual(call("adminLogic.js", f'M.setSubscriptionEnabled({json.dumps(ALERTS)}, "missing", true)'), ALERTS)

    def test_toggle_adds_enabled_when_the_block_has_none(self):
        text = 'subscriptions:\n  - id: "a"\n    alert_type: "critical"\n    recipients: ["a@x.io"]\n  - id: "b"\n    alert_type: "critical"\n    recipients: ["b@x.io"]\n    enabled: true\n'
        new = call("adminLogic.js", f'M.setSubscriptionEnabled({json.dumps(text)}, "a", false)')
        subs = call("adminLogic.js", f"M.parseSubscriptions({json.dumps(new)})")
        self.assertFalse(subs[0]["enabled"])
        self.assertTrue(subs[1]["enabled"])

    def test_subscription_validation_and_recipient_split(self):
        e = call("adminLogic.js", 'M.validateSubscription({id:"!",recipients:[]}, [])')
        self.assertEqual(sorted(e), ["id", "recipients"])
        self.assertEqual(call("adminLogic.js", 'M.validateSubscription({id:"ok-1",recipients:["a@x.io"]}, ["ok-1"])'), {"id": "That id is already used."})
        self.assertEqual(call("adminLogic.js", 'M.splitRecipients("a@x.io, b@x.io;c@x.io  d@x.io")'), ["a@x.io", "b@x.io", "c@x.io", "d@x.io"])
        self.assertEqual(call("adminLogic.js", 'M.validateSubscription({id:"ok-1",recipients:["bad"]}, [])')["recipients"], "One of the addresses is not valid.")

    def test_line_diff(self):
        d = call("adminLogic.js", 'M.lineDiff("a\\nb\\nc", "a\\nc\\nd")')
        self.assertEqual(d, [{"type": "-", "line": "b"}, {"type": "+", "line": "d"}])


def ticket(ref, status="open", state="ok", minutes=60, assignee=None, priority="P3", **extra):
    return {"ref": ref, "status": status, "subject": f"subject {ref}", "priority": priority, "assignee_email": assignee, "requester_email": "r@x.io", "team": "Ops", "kind": "bug",
            "sla": {"priority": priority, "response": {"state": "met"}, "resolution": {"state": state, "minutes_remaining": minutes}}, **extra}


@unittest.skipUnless(NODE, "node is not installed")
class SupportLogic(unittest.TestCase):
    def test_priority_matches_the_server_rule(self):
        p = lambda i, u: call("adminLogic.js", f"M.priorityFor({json.dumps(i)}, {json.dumps(u)})")  # noqa: E731
        self.assertEqual(p("individual", "low"), "P4")
        self.assertEqual(p("individual", "normal"), "P4")
        self.assertEqual(p("team", "normal"), "P3")
        self.assertEqual(p("team", "urgent"), "P2")
        self.assertEqual(p("organization", "urgent"), "P1")
        self.assertEqual(p("organization", "high"), "P1")

    def test_priority_follows_a_custom_policy(self):
        pol = {"impact_weights": {"individual": 1, "team": 2, "organization": 3}, "urgency_weights": {"low": 1, "normal": 2, "high": 3, "urgent": 4},
               "priority_thresholds": [{"priority": "P1", "min_score": 2}, {"priority": "P4", "min_score": 0}]}
        self.assertEqual(call("adminLogic.js", f'M.priorityFor("individual","normal",{json.dumps(pol)})'), "P1")

    def test_matrix_is_a_full_grid(self):
        m = call("adminLogic.js", "M.priorityMatrix()")
        self.assertEqual([r["impact"] for r in m], ["individual", "team", "organization"])
        self.assertTrue(all(len(r["cells"]) == 4 for r in m))

    def test_inbox_order_puts_breached_first_then_least_time_left_and_resolved_last(self):
        tickets = [ticket("OK", state="ok", minutes=500), ticket("LATE", state="breached", minutes=-30), ticket("RISK", state="at_risk", minutes=20),
                   ticket("DONE", status="resolved", state="met", minutes=None), ticket("SOON", state="ok", minutes=40)]
        order = [t["ref"] for t in call("adminLogic.js", f"M.sortInbox({json.dumps(tickets)})")]
        self.assertEqual(order, ["LATE", "RISK", "SOON", "OK", "DONE"])

    def test_filters_and_counts(self):
        tickets = [ticket("A", state="breached", minutes=-5, assignee="me@x.io"), ticket("B", priority="P1"), ticket("C", status="closed", state="met", minutes=None)]
        refs = lambda f: [t["ref"] for t in call("adminLogic.js", f"M.filterTickets({json.dumps(tickets)}, {json.dumps(f)}, 'me@x.io')")]  # noqa: E731
        self.assertEqual(refs({"status": "open_all"}), ["A", "B"])
        self.assertEqual(refs({"breached": True}), ["A"])
        self.assertEqual(refs({"mine": "assigned"}), ["A"])
        self.assertEqual(refs({"mine": "unassigned", "status": "open_all"}), ["B"])
        self.assertEqual(refs({"priority": "P1"}), ["B"])
        self.assertEqual(refs({"q": "subject c"}), ["C"])
        c = call("adminLogic.js", f"M.queueCounts({json.dumps(tickets)}, 'me@x.io')")
        self.assertEqual((c["open"], c["breached"], c["unassigned"], c["mine"]), (2, 1, 1, 1))

    def test_minutes_label(self):
        self.assertEqual(call("adminLogic.js", "M.minutesLabel(45)"), "45m left")
        self.assertEqual(call("adminLogic.js", "M.minutesLabel(-120)"), "2h over")
        self.assertEqual(call("adminLogic.js", "M.minutesLabel(2880)"), "2d left")
        self.assertEqual(call("adminLogic.js", "M.minutesLabel(null)"), "")

    def test_routing_explanation_names_the_team_or_says_unrouted(self):
        t = call("adminLogic.js", 'M.routingExplanation({team:"Ops",kind:"access",finding_id:"FIND-1",priority:"P2",impact:"team",severity:"high"})')
        self.assertIn("Routed to Ops", t)
        self.assertIn("FIND-1", t)
        self.assertIn("P2", t)
        self.assertIn("Not routed", call("adminLogic.js", 'M.routingExplanation({team:null,kind:"bug",severity:"low"})'))


@unittest.skipUnless(NODE, "node is not installed")
class GovernanceAndFaq(unittest.TestCase):
    def test_board_columns_progress_and_reviewer_load(self):
        items = [{"id": 1, "decision": None, "reviewer": "m@x.io"}, {"id": 2, "decision": "certify", "reviewer": "m@x.io"}, {"id": 3, "decision": "revoke", "reviewer": ""}, {"id": 4, "decision": None, "reviewer": "n@x.io"}]
        b = call("adminLogic.js", f"M.campaignBoard({json.dumps(items)})")
        self.assertEqual([len(b["pending"]), len(b["certified"]), len(b["revoke"])], [2, 1, 1])
        load = call("adminLogic.js", f"M.reviewerLoad({json.dumps(items)})")
        self.assertEqual(sorted((r["reviewer"], r["pending"]) for r in load), [("(no reviewer)", 0), ("m@x.io", 1), ("n@x.io", 1)])
        p = call("adminLogic.js", 'M.campaignProgress({total:4,decided:3,status:"open",due_date:"2000-01-01"})')
        self.assertEqual((p["pct"], p["state"]), (75, "overdue"))
        self.assertEqual(call("adminLogic.js", 'M.campaignProgress({total:0,decided:0,status:"closed",due_date:"2999-01-01"})')["state"], "closed")
        self.assertEqual(call("adminLogic.js", 'M.campaignProgress({total:2,decided:2,status:"open",due_date:"2999-01-01"})')["state"], "complete")

    def test_precheck_tone(self):
        self.assertEqual(call("adminLogic.js", 'M.precheckTone("Blocked: conflicts")'), "bad")
        self.assertEqual(call("adminLogic.js", 'M.precheckTone("Needs review: privileged")'), "warn")
        self.assertEqual(call("adminLogic.js", 'M.precheckTone("OK to grant")'), "good")

    def test_faq_slugs_are_unique_and_stable_and_categories_known(self):
        pairs = [["How do I log in?", "Use your email."], ["How do I log in?", "Again."], ["What is a connector?", "A feed from Tenable."], ["Odd one", "x"]]
        items = call("adminLogic.js", f"M.buildFaq({json.dumps(pairs)})")
        self.assertEqual(len({i["slug"] for i in items}), 4)
        self.assertEqual(items[0]["slug"], "how-do-i-log-in")
        cats = call("adminLogic.js", "M.FAQ_CATEGORIES")
        self.assertTrue(all(i["category"] in cats for i in items))
        self.assertEqual(items[2]["category"], "Data and connectors")

    def test_faq_search_needs_every_word_and_ranks_questions_first(self):
        items = call("adminLogic.js", 'M.buildFaq([["Is it SOC2 compliant?","No, it is not certified."],["What is SOC triage?","Alerts are ranked. Compliant with nothing."],["Other","soc2 mentioned only in the answer"]])')
        hits = call("adminLogic.js", f"M.searchFaq({json.dumps(items)}, 'soc2')")
        self.assertEqual([h["question"] for h in hits], ["Is it SOC2 compliant?", "Other"])
        self.assertEqual(call("adminLogic.js", f"M.searchFaq({json.dumps(items)}, 'soc2 triage')"), [])
        self.assertEqual(len(call("adminLogic.js", f"M.searchFaq({json.dumps(items)}, '')")), 3)

    def test_the_real_faq_array_builds_and_every_question_gets_a_unique_slug(self):
        src = (JS / "pages" / "faq.js").read_text(encoding="utf-8")
        pairs = re.findall(r'^  \["(.+?)",\s*$', src, re.M)
        slugs = call("adminLogic.js", f"M.buildFaq({json.dumps([[q, 'a'] for q in pairs])}).map(i=>i.slug)")
        self.assertEqual(len(slugs), len(pairs))
        self.assertEqual(len(set(slugs)), len(slugs))
        self.assertTrue(all(s for s in slugs))


NAV = [
    {"group": "Home", "id": "home", "items": [{"path": "/", "label": "Dashboard", "exact": True}, {"path": "/inbox", "label": "Inbox"}]},
    {"group": "Infrastructure & Exposure", "id": "infra", "number": "4", "items": [{"path": "/capabilities?area=infra", "label": "Module overview"}, {"path": "/infrastructure", "label": "Infrastructure Vulnerabilities"}], "connectors": [{"path": "/tenable", "label": "Tenable"}]},
    {"group": "Administration", "id": "admin", "number": "8", "items": [{"path": "/admin/people", "label": "Users & Teams"}]},
    {"group": "Help", "id": "help", "items": [{"path": "/faq", "label": "FAQ"}]},
]


@unittest.skipUnless(NODE, "node is not installed")
class ShellLogic(unittest.TestCase):
    def crumbs(self, path, search="", heading="Page"):
        return call("shellLogic.js", f"M.buildCrumbs({json.dumps(NAV)}, {json.dumps(path)}, {json.dumps(search)}, {json.dumps(heading)})")

    def test_home_and_auth_pages_have_no_breadcrumbs(self):
        self.assertEqual(self.crumbs("/"), [])
        self.assertEqual(self.crumbs("/login"), [])

    def test_module_page_shows_module_then_page_with_an_accent(self):
        c = self.crumbs("/infrastructure", "", "Infrastructure Vulnerabilities")
        self.assertEqual([x["label"] for x in c], ["Infrastructure & Exposure", "Infrastructure Vulnerabilities"])
        self.assertEqual(c[0]["href"], "/capabilities?area=infra")
        self.assertTrue(c[0]["accent"].startswith("#"))
        self.assertNotIn("href", c[1])

    def test_connector_page_belongs_to_its_module(self):
        self.assertEqual(self.crumbs("/tenable")[0]["label"], "Infrastructure & Exposure")

    def test_help_account_and_unknown_pages(self):
        self.assertEqual([x["label"] for x in self.crumbs("/faq", "", "FAQ")], ["Help", "FAQ"])
        self.assertEqual([x["label"] for x in self.crumbs("/profile", "", "Profile")], ["Account", "Profile"])
        self.assertEqual([x["label"] for x in self.crumbs("/nowhere", "", "Mystery")], ["Mystery"])

    def test_module_overview_page_does_not_repeat_itself(self):
        c = self.crumbs("/capabilities", "?area=infra", "All modules")
        self.assertEqual(c[0]["label"], "Infrastructure & Exposure")

    def test_every_module_has_a_distinct_accent(self):
        a = call("shellLogic.js", "M.MODULE_ACCENTS")
        self.assertEqual(len(a), 8)
        self.assertEqual(len(set(a.values())), 8)

    def test_favourites_parse_toggle_and_cap(self):
        self.assertEqual(call("shellLogic.js", 'M.parseFavourites("not json")'), [])
        self.assertEqual(call("shellLogic.js", 'M.parseFavourites(JSON.stringify(["/queue","javascript:x",5,"/soc"]))'), ["/queue", "/soc"])
        self.assertEqual(call("shellLogic.js", 'M.toggleFavourite(["/a"], "/b")'), ["/a", "/b"])
        self.assertEqual(call("shellLogic.js", 'M.toggleFavourite(["/a","/b"], "/a")'), ["/b"])
        full = [f"/p{i}" for i in range(8)]
        out = call("shellLogic.js", f'M.toggleFavourite({json.dumps(full)}, "/new")')
        self.assertEqual(len(out), 8)
        self.assertEqual(out[-1], "/new")
        self.assertNotIn("/p0", out)

    def test_favourites_that_no_longer_exist_are_dropped(self):
        out = call("shellLogic.js", f'M.resolveFavourites(["/infrastructure","/gone","/faq"], {json.dumps(NAV)}).map(i => i.path)')
        self.assertEqual(out, ["/infrastructure", "/faq"])
        out = call("shellLogic.js", f'M.resolveFavourites(["/infrastructure","/faq"], {json.dumps(NAV)}, (it, g) => g.id !== "infra").map(i => i.path)')
        self.assertEqual(out, ["/faq"])

    def test_notification_filter_group_and_counts(self):
        ns = [{"id": "1", "category": "SLA", "message": "breach", "severity": "danger"}, {"id": "2", "category": "SLA", "message": "soon", "severity": "warning"},
              {"id": "3", "category": "KEV", "message": "kev hit", "severity": "danger"}, {"id": "4", "category": "Exception", "message": "expiring", "severity": "info"}]
        read = {"2", "3"}
        js = f"const read = new Set({json.dumps(sorted(read))}); const isRead = (id) => read.has(id); const ns = {json.dumps(ns)};"
        out = run_js(js + "console.log(JSON.stringify({ unread: M.filterNotifications(ns,{filter:'unread'},isRead).map(n=>n.id), crit: M.filterNotifications(ns,{filter:'critical'},isRead).map(n=>n.id),"
                          " cat: M.filterNotifications(ns,{category:'SLA'},isRead).map(n=>n.id), q: M.filterNotifications(ns,{q:'KEV'},isRead).map(n=>n.id),"
                          " counts: M.notificationCounts(ns,isRead), groups: M.groupNotifications(ns,isRead).map(g=>[g.category,g.unread,g.items.map(i=>i.id)]) }));", "shellLogic.js")
        self.assertEqual(out["unread"], ["1", "4"])
        self.assertEqual(out["crit"], ["1", "3"])
        self.assertEqual(out["cat"], ["1", "2"])
        self.assertEqual(out["q"], ["3"])
        self.assertEqual(out["counts"], {"all": 4, "unread": 2, "critical": 2})
        self.assertEqual(out["groups"][0][0:2], ["Exception", 1] if out["groups"][0][0] == "Exception" else ["SLA", 1])
        sla = next(g for g in out["groups"] if g[0] == "SLA")
        self.assertEqual(sla[2], ["1", "2"])  # unread first, then the read one

    def test_badge_text_caps_at_nine(self):
        self.assertEqual(call("shellLogic.js", "[M.badgeText(0), M.badgeText(9), M.badgeText(10)]"), ["0", "9", "9+"])

    def test_checklist_summary(self):
        data = {"steps": [{"id": "a", "done": True}, {"id": "b", "done": False, "title": "B"}, {"id": "c", "done": False, "optional": True}]}
        s = call("shellLogic.js", f"M.checklistSummary({json.dumps(data)})")
        self.assertEqual((s["done"], s["total"], s["pct"], s["complete"]), (1, 2, 50, False))
        self.assertEqual(s["next"]["id"], "b")
        done = call("shellLogic.js", 'M.checklistSummary({steps:[{id:"a",done:true}]})')
        self.assertTrue(done["complete"])
        self.assertIsNone(done["next"])
        empty = call("shellLogic.js", "M.checklistSummary(null)")
        self.assertEqual((empty["total"], empty["pct"], empty["complete"]), (0, 100, False))

    def test_dismiss_key_is_per_user_and_case_insensitive(self):
        self.assertEqual(call("shellLogic.js", 'M.checklistDismissKey("A@X.io")'), call("shellLogic.js", 'M.checklistDismissKey("a@x.io")'))
        self.assertNotEqual(call("shellLogic.js", 'M.checklistDismissKey("a@x.io")'), call("shellLogic.js", 'M.checklistDismissKey("b@x.io")'))

    def test_preferences_fall_back_to_defaults(self):
        self.assertEqual(call("shellLogic.js", '[M.normTheme("neon"), M.normTheme("dark"), M.normDensity("tiny"), M.normDensity("compact")]'), ["auto", "dark", "comfortable", "compact"])


@unittest.skipUnless(NODE, "node is not installed")
@unittest.skipUnless(NODE, "node is not installed")
class ModuleFocus(unittest.TestCase):
    def test_a_module_overview_opens_its_module_even_without_an_overview_item(self):
        # Administration has no "Module overview" entry in the sidebar, so /capabilities?area=admin used to leave the picker showing.
        ids = call("nav.js", 'M.findModule("/capabilities", "?area=admin")?.id')
        self.assertEqual(ids, "admin")
        self.assertEqual(call("nav.js", 'M.findModule("/capabilities", "?area=soc")?.id'), "soc")

    def test_all_modules_with_no_area_focuses_nothing(self):
        self.assertIsNone(call("nav.js", 'M.findModule("/capabilities", "")?.id ?? null'))

    def test_admin_only_pages_are_marked_by_their_tip_for_the_shell_to_hide(self):
        src = (JS / "nav.js").read_text(encoding="utf-8")
        self.assertIn('tip: "Admin-only', src)
        shell = (JS / "shell.js").read_text(encoding="utf-8")
        self.assertIn("data-admin-only", shell)  # the sidebar hides them from non-administrators; the server is still the boundary


class SignInRedirect(unittest.TestCase):
    def test_only_paths_inside_the_app_are_followed(self):
        ok = ["/", "/queue?priority=High", "/admin/people"]
        bad = ["https://evil.example/x", "//evil.example", "/\\evil", "javascript:alert(1)", "", "queue", "/ok\nx"]
        r = lambda v: call("pages/login.js", f"M.safeRedirect({json.dumps(v)})")  # noqa: E731
        for v in ok:
            self.assertEqual(r(v), v)
        for v in bad:
            self.assertEqual(r(v), "/", v)


class PageContract(unittest.TestCase):
    """Static checks on the page modules themselves (no Node needed)."""

    def src(self, name):
        return (JS / "pages" / f"{name}.js").read_text(encoding="utf-8")

    def test_every_page_keeps_title_and_render(self):
        for name in PAGES:
            s = self.src(name)
            self.assertRegex(s, r"export const title = ", name)
            self.assertRegex(s, r"export async function render\(container\)", name)

    def test_pages_that_start_timers_or_listeners_register_cleanup(self):
        for name in ("adminSettings", "usersTeams", "iam", "support", "faq", "notificationSettings", "inbox", "profile"):
            self.assertIn("onCleanup", self.src(name), name)

    def test_no_blocking_browser_dialogs(self):
        for name in PAGES:
            s = self.src(name)
            for bad in ("window.confirm", "window.prompt"):
                self.assertNotIn(bad, s, f"{name} uses {bad}")
            self.assertIsNone(re.search(r"(?<![\w.])(alert|confirm|prompt)\((?!s\))", s), f"{name} calls a blocking browser dialog")

    def test_login_keeps_the_sso_logic_and_current_product_copy(self):
        s = self.src("login")
        self.assertIn("api.authOidcConfig()", s)
        self.assertIn("oidc.enabled", s)
        self.assertIn("/api/auth/oidc/login", s)
        self.assertIn("api.authLogin(", s)
        self.assertIn("authHeroHtml()", s)
        self.assertNotRegex(s, r"(?i)deloitte")

    def test_admin_pages_never_print_environment_values(self):
        s = self.src("adminSettings")
        self.assertNotRegex(s, r"process\.env|session_secret\b[^_]*\}\s*<", "no secret value is rendered")
        self.assertIn("never its value", s)

    def test_shell_files_are_linked_additively(self):
        html = (JS.parent / "index.html").read_text(encoding="utf-8")
        for css in ("style.css", "ui.css", "soc.css", "modules.css", "shell.css", "admin.css"):
            self.assertIn(f"/static/{css}", html)
        app = (JS / "app.js").read_text(encoding="utf-8")
        for needle in ("initShell()", "shellAfterSidebar()", "shellAfterPage("):
            self.assertIn(needle, app)


if __name__ == "__main__":
    unittest.main()
