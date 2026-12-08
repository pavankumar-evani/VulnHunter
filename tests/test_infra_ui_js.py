"""Pure JavaScript behind the rebuilt Infrastructure and assets pages (infraLogic.js), run under Node: facet state kept in the URL, filtering and sorting of assets, findings hubs, blast
radius, attack chains, dependencies, firewall, controls, quantum readiness and the AI taxonomy, aggregation, selection plans, optimistic edits and their rollback, validation, layouts. Plus a
contract check that every page of the group keeps `title` and `render(container)`, cleans up and uses no blocking dialogs. Skipped without Node. The DOM parts were checked in a browser."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "js"
MOD = "infraLogic.js"


def run_js(body):
    uri = (JS / MOD).as_uri()
    script = f"import * as M from {json.dumps(uri)};\n{body}"
    proc = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


def call(expr):
    return run_js(f"console.log(JSON.stringify({expr}));")


ASSETS = [
    {"name": "web-01", "type": "unix-server", "ip": "10.0.0.5", "mac": None, "os": "Ubuntu 18.04", "finding_count": 5, "critical_count": 2, "highest_severity": "Critical", "kev_count": 1, "owner": "ana@x", "team": "Web", "environment": "prod", "risk_score": 80, "risk_tier": "Critical", "eol_status": {"status": "eol"}, "suggestion": None},
    {"name": "web-02", "type": "unix-server", "ip": "10.0.0.6", "os": "Ubuntu 22.04", "finding_count": 2, "critical_count": 0, "highest_severity": "Medium", "kev_count": 0, "owner": None, "team": None, "environment": "unknown", "risk_score": 20, "risk_tier": "Low", "eol_status": {"status": "supported"}, "suggestion": {"owner": "ana@x", "team": "Web", "confidence": 0.9, "reasons": ["same /24"]}},
    {"name": "db-01", "type": "windows-server", "ip": None, "os": "Windows Server 2012 R2", "finding_count": 9, "critical_count": 1, "highest_severity": "High", "kev_count": 2, "owner": None, "team": None, "environment": "staging", "risk_score": 55, "risk_tier": "High", "eol_status": {"status": "eol-soon"}, "suggestion": None},
    {"name": "cam-1", "type": "iot-ot-device", "ip": "10.9.9.9", "os": "Axis", "finding_count": 1, "critical_count": 0, "highest_severity": "Low", "kev_count": 0, "owner": "bob@x", "team": "OT", "environment": None, "risk_score": None, "risk_tier": None, "eol_status": None, "suggestion": None},
]


@unittest.skipUnless(NODE, "node is not installed")
class FacetStateTests(unittest.TestCase):
    SPEC = 'const SPEC={q:{def:""},sev:{def:"",values:["","High","Low"]},kev:{bool:true},sort:{def:"risk"},dir:{def:"desc",values:["asc","desc"]}};'

    def test_defaults_give_an_empty_query(self):
        self.assertEqual(run_js(self.SPEC + 'console.log(JSON.stringify(M.facetsToSearch(M.parseFacets("",SPEC),SPEC)));'), "")

    def test_round_trip_keeps_only_non_defaults(self):
        out = run_js(self.SPEC + 'const st=M.parseFacets("?q=web&sev=High&kev=true&sort=name&dir=asc",SPEC); console.log(JSON.stringify({st, s:M.facetsToSearch(st,SPEC)}));')
        self.assertEqual(out["st"], {"q": "web", "sev": "High", "kev": True, "sort": "name", "dir": "asc"})
        self.assertEqual(sorted(out["s"].lstrip("?").split("&")), sorted("q=web&sev=High&kev=true&sort=name&dir=asc".split("&")))

    def test_values_outside_the_list_fall_back_and_text_is_capped(self):
        out = run_js(self.SPEC + 'console.log(JSON.stringify(M.parseFacets("?sev=Bogus&dir=sideways&q=" + "x".repeat(500),SPEC)));')
        self.assertEqual((out["sev"], out["dir"], len(out["q"])), ("", "desc", 200))

    def test_chips_and_clear(self):
        out = run_js(self.SPEC + 'const st=M.parseFacets("?q=a&kev=1",SPEC); console.log(JSON.stringify({chips:M.activeFacets(st,SPEC,{q:"Search"}).map(c=>[c.key,c.label,c.value]), cleared:M.clearFacet(st,SPEC,"kev")}));')
        self.assertEqual(out["chips"], [["q", "Search", "a"], ["kev", "kev", "on"]])
        self.assertFalse(out["cleared"]["kev"])
        self.assertEqual(out["cleared"]["q"], "a")

    def test_extra_params_are_appended(self):
        self.assertEqual(run_js(self.SPEC + 'console.log(JSON.stringify(M.facetsToSearch(M.parseFacets("",SPEC),SPEC,{tab:"import",x:""})));'), "?tab=import")


@unittest.skipUnless(NODE, "node is not installed")
class HelperTests(unittest.TestCase):
    def test_match_text_needs_every_term_and_ignores_case(self):
        self.assertEqual(call('[M.matchText("web prod","WEB-01","prod"), M.matchText("web dev","web-01","prod"), M.matchText("", "x"), M.matchText("a", null, undefined, "A")]'), [True, False, True, True])

    def test_sort_puts_empty_values_last_in_both_directions_and_is_stable(self):
        rows = [{"n": "b", "v": 2}, {"n": "x", "v": None}, {"n": "a", "v": 2}, {"n": "c", "v": 9}]
        asc = run_js(f'console.log(JSON.stringify(M.sortBy({json.dumps(rows)}, r=>r.v, "asc").map(r=>r.n)));')
        desc = run_js(f'console.log(JSON.stringify(M.sortBy({json.dumps(rows)}, r=>r.v, "desc").map(r=>r.n)));')
        self.assertEqual(asc, ["b", "a", "c", "x"])
        self.assertEqual(desc, ["c", "b", "a", "x"])

    def test_sort_is_natural_for_text(self):
        self.assertEqual(call('M.sortBy([{n:"srv10"},{n:"srv2"},{n:"Srv1"}], r=>r.n, "asc").map(r=>r.n)'), ["Srv1", "srv2", "srv10"])

    def test_count_by_skips_empty_and_orders_by_count(self):
        self.assertEqual(call('M.countBy([{t:"a"},{t:"b"},{t:"a"},{t:""},{t:null}], r=>r.t)'), [{"value": "a", "count": 2}, {"value": "b", "count": 1}])

    def test_pct_and_num(self):
        self.assertEqual(call('[M.pct(1,3), M.pct(1,0), M.num(4), M.num("4"), M.num(NaN), M.num(null)]'), [33, 0, 4, 0, 0, 0])


@unittest.skipUnless(NODE, "node is not installed")
class AssetInventoryTests(unittest.TestCase):
    def names(self, search):
        return run_js(f'const f=M.parseAssetState({json.dumps(search)}); console.log(JSON.stringify(M.sortAssets(M.filterAssets({json.dumps(ASSETS)}, f), f.sort, f.dir).map(a=>a.name)));')

    def test_default_order_is_highest_risk_first_with_unscored_last(self):
        self.assertEqual(self.names(""), ["web-01", "db-01", "web-02", "cam-1"])

    def test_owner_facets(self):
        self.assertEqual(self.names("?owner=unowned"), ["db-01", "web-02"])
        self.assertEqual(self.names("?owner=owned"), ["web-01", "cam-1"])
        self.assertEqual(self.names("?owner=suggested"), ["web-02"])

    def test_legacy_deep_links_still_work(self):
        self.assertEqual(self.names("?risk_tier=Critical,High"), ["web-01", "db-01"])
        self.assertEqual(self.names("?owner=unassigned"), ["db-01", "web-02"])

    def test_tier_type_env_eol_kev_and_text(self):
        self.assertEqual(self.names("?tier=Low"), ["web-02"])
        self.assertEqual(self.names("?type=windows-server"), ["db-01"])
        self.assertEqual(self.names("?env=unknown"), ["web-02", "cam-1"])
        self.assertEqual(self.names("?eol=eol-soon"), ["db-01"])
        self.assertEqual(self.names("?eol=unknown"), ["cam-1"])
        self.assertEqual(self.names("?kev=true"), ["web-01", "db-01"])
        self.assertEqual(self.names("?q=ubuntu%2022"), ["web-02"])

    def test_sort_by_name_and_findings(self):
        self.assertEqual(self.names("?sort=name&dir=asc"), ["cam-1", "db-01", "web-01", "web-02"])
        self.assertEqual(self.names("?sort=findings&dir=desc"), ["db-01", "web-01", "web-02", "cam-1"])

    def test_kpis_and_facet_counts(self):
        k = call(f"M.assetKpis({json.dumps(ASSETS)})")
        self.assertEqual((k["total"], k["critical"], k["kev"], k["unowned"], k["suggested"], k["eol"], k["findings"]), (4, 2, 2, 2, 1, 2, 17))
        fc = call(f"M.assetFacetCounts({json.dumps(ASSETS)})")
        self.assertEqual([t["count"] for t in fc["tiers"]], [1, 1, 0, 1])

    def test_optimistic_patch_and_exact_rollback(self):
        out = run_js(f'const a={json.dumps(ASSETS)}; const {{next,prev}}=M.applyAssetPatch(a,"web-02",{{owner:"zed@x"}}); const back=M.rollbackAsset(next,prev); console.log(JSON.stringify({{after:next[1].owner, before:prev.owner, restored:back[1].owner, same:JSON.stringify(back)===JSON.stringify(a)}}));')
        self.assertEqual(out, {"after": "zed@x", "before": None, "restored": None, "same": True})

    def test_patch_of_an_unknown_asset_changes_nothing(self):
        out = run_js(f'const a={json.dumps(ASSETS)}; const r=M.applyAssetPatch(a,"nope",{{owner:"x"}}); console.log(JSON.stringify({{prev:r.prev, same:JSON.stringify(r.next)===JSON.stringify(a), rb:M.rollbackAsset(a,null)===a}}));')
        self.assertEqual(out, {"prev": None, "same": True, "rb": True})

    def test_suggestion_patch(self):
        self.assertEqual(call(f"M.suggestionPatch({json.dumps(ASSETS[1])})"), {"owner": "ana@x", "team": "Web", "suggestion": None})
        self.assertIsNone(call(f"M.suggestionPatch({json.dumps(ASSETS[0])})"))

    def test_ip_and_mac_validation(self):
        self.assertEqual(call('["", "10.1.2.3", "10.1.2.300", "2001:db8::1", "banana"].map(M.validateIp)'), ["", "", "Each part of an IPv4 address is 0 to 255.", "", "Enter an IPv4 or IPv6 address, or leave it empty."])
        self.assertEqual(call('["", "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aa:bb"].map(M.validateMac).map(x=>x===""?"ok":"bad")'), ["ok", "ok", "ok", "bad"])


@unittest.skipUnless(NODE, "node is not installed")
class BulkTests(unittest.TestCase):
    def test_plan_for_suggestions_keeps_only_unowned_with_a_suggestion(self):
        out = call(f'(({{picked,usable,skipped,truncated}})=>({{picked,names:usable.map(a=>a.name),skipped,truncated}}))(M.bulkPlan(new Set(["web-01","web-02","ghost"]),{json.dumps(ASSETS)},"suggestion"))')
        self.assertEqual(out, {"picked": 2, "names": ["web-02"], "skipped": 1, "truncated": 0})

    def test_plan_is_capped(self):
        many = [{"name": f"a{i}", "owner": None} for i in range(250)]
        out = call(f'(({{usable,truncated}})=>({{n:usable.length,truncated}}))(M.bulkPlan(new Set({json.dumps([a["name"] for a in many])}),{json.dumps(many)},"all"))')
        self.assertEqual(out, {"n": 200, "truncated": 50})

    def test_map_limit_reports_each_outcome_and_respects_the_limit(self):
        out = run_js('let live=0,peak=0; const r=await M.mapLimit([1,2,3,4,5,6],2,async(x)=>{live++;peak=Math.max(peak,live);await new Promise(r=>setTimeout(r,5));live--; if(x===3) throw new Error("no"); return x*2;}); console.log(JSON.stringify({peak, ok:r.map(x=>x.ok), vals:r.filter(x=>x.ok).map(x=>x.value), err:r[2].error.message}));')
        self.assertLessEqual(out["peak"], 2)
        self.assertEqual(out["ok"], [True, True, False, True, True, True])
        self.assertEqual(out["vals"], [2, 4, 8, 10, 12])
        self.assertEqual(out["err"], "no")

    def test_map_limit_of_nothing(self):
        self.assertEqual(run_js("console.log(JSON.stringify(await M.mapLimit([],5,async()=>1)));"), [])


HUB = [
    {"id": "F1", "title": "Log4Shell", "severity": "Critical", "priority": "Critical", "cve": "CVE-1", "asset": {"name": "a", "os": "Cisco IOS"}, "kev": {"listed": True}, "sla": {"days_remaining": -3, "breached": True}, "first_seen": "2020-01-01", "owner": ""},
    {"id": "F2", "title": "Cert expired", "severity": "Low", "priority": "Low", "cve": None, "asset": {"name": "b", "os": "Cisco IOS"}, "kev": None, "sla": {"days_remaining": 40, "breached": False}, "first_seen": "2026-12-01", "owner": "x", "cloud_provider": "AWS"},
    {"id": "F3", "title": "Weak cipher", "severity": "High", "priority": "High", "cve": "CVE-3", "asset": {"name": "b", "os": "PLC"}, "kev": {"listed": False}, "sla": {"days_remaining": 2, "breached": False}, "first_seen": "2026-11-20", "owner": ""},
]


@unittest.skipUnless(NODE, "node is not installed")
class HubTests(unittest.TestCase):
    def ids(self, search, sub=""):
        sub_fn = sub or '()=>""'
        return run_js(f'const f=M.parseFacets({json.dumps(search)},M.HUB_SPEC); console.log(JSON.stringify(M.hubFilter({json.dumps(HUB)}, f, {{subOf:{sub_fn}, ownerOf:x=>x.owner, today:new Date("2026-12-08")}}).map(x=>x.id)));')

    def test_filters(self):
        self.assertEqual(self.ids(""), ["F1", "F2", "F3"])
        self.assertEqual(self.ids("?sev=Critical"), ["F1"])
        self.assertEqual(self.ids("?kev=true"), ["F1"])
        self.assertEqual(self.ids("?sla=breached"), ["F1"])
        self.assertEqual(self.ids("?sla=at_risk"), ["F3"])
        self.assertEqual(self.ids("?owner=unowned"), ["F1", "F3"])
        self.assertEqual(self.ids("?asset=b"), ["F2", "F3"])
        self.assertEqual(self.ids("?prov=AWS"), ["F2"])
        self.assertEqual(self.ids("?prov=Not%20attributed"), ["F1", "F3"])
        self.assertEqual(self.ids("?dev=PLC"), ["F3"])
        self.assertEqual(self.ids("?seen=30"), ["F2", "F3"])
        self.assertEqual(self.ids("?age=90%2B"), ["F1"])
        self.assertEqual(self.ids("?q=cve-3"), ["F3"])

    def test_sub_filter_uses_the_page_classifier(self):
        self.assertEqual(self.ids("?sub=cert", '(x)=>x.title.startsWith("Cert")?"cert":"other"'), ["F2"])

    def test_kpis(self):
        k = call(f"M.hubKpis({json.dumps(HUB)}, x=>x.owner)")
        self.assertEqual((k["total"], k["critical"], k["high"], k["kev"], k["breached"], k["atRisk"], k["unowned"], k["assets"]), (3, 1, 1, 1, 1, 1, 2, 2))

    def test_severity_mix_and_age_buckets(self):
        self.assertEqual(call(f"M.severityMix({json.dumps(HUB)})"), {"Critical": 1, "High": 1, "Medium": 0, "Low": 1})
        buckets = run_js(f'console.log(JSON.stringify(M.ageBuckets({json.dumps(HUB)}, new Date("2026-12-08"))));')
        self.assertEqual({b["bucket"]: b["count"] for b in buckets}, {"0-30": 2, "31-60": 0, "61-90": 0, "90+": 1})

    def test_sort_by_priority_then_by_sla(self):
        self.assertEqual(call(f'M.sortHub({json.dumps(HUB)},"priority","desc").map(x=>x.id)'), ["F1", "F3", "F2"])
        self.assertEqual(call(f'M.sortHub({json.dumps(HUB)},"sla","asc").map(x=>x.id)'), ["F1", "F3", "F2"])
        self.assertEqual(call(f'M.sortHub({json.dumps(HUB)},"nonsense","desc").map(x=>x.id)'), ["F1", "F3", "F2"])

    def test_certificate_kinds_are_read_from_the_title_and_unmatched_is_other(self):
        titles = ["The certificate has expired", "Certificate expires in 12 days", "TLS 1.0 enabled", "Uses SHA-1 signature", "Self-signed certificate", "Something else entirely"]
        self.assertEqual(call(f"{json.dumps(titles)}.map(M.certKind)"), ["Expired", "Expiring", "Weak protocol", "Weak crypto", "Trust or chain", "Other"])

    def test_new_since(self):
        self.assertEqual(call(f'M.newSince({json.dumps(HUB)}, new Set(["F1"]))'), 2)


MAPPINGS = [
    {"name": "a", "type": "unix-server", "os": "x", "owner": "Unowned", "team": "-", "vulnCount": 12, "criticalCount": 2},
    {"name": "b", "type": "application", "os": "y", "owner": "ana", "team": "W", "vulnCount": 3, "criticalCount": 0},
]


@unittest.skipUnless(NODE, "node is not installed")
class MappingTests(unittest.TestCase):
    def names(self, search):
        return run_js(f'console.log(JSON.stringify(M.filterAssetGroups({json.dumps(MAPPINGS)}, M.parseFacets({json.dumps(search)},M.MAP_SPEC)).map(g=>g.name)));')

    def test_asset_groups(self):
        self.assertEqual(self.names("?min=5"), ["a"])
        self.assertEqual(self.names("?owner=unowned"), ["a"])
        self.assertEqual(self.names("?sev=Critical"), ["a"])
        self.assertEqual(self.names("?type=application"), ["b"])
        self.assertEqual(self.names("?q=ana"), ["b"])

    def test_subnets_and_concentration(self):
        subs = [{"subnet": "10.0.0", "assetNames": ["a", "b"], "vulnCount": 9}, {"subnet": "10.1.0", "assetNames": ["c"], "vulnCount": 1}]
        self.assertEqual(call(f'M.filterSubnets({json.dumps(subs)}, {{min:"5", q:""}}).map(s=>s.subnet)'), ["10.0.0"])
        self.assertEqual(call(f'M.filterSubnets({json.dumps(subs)}, {{min:"", q:"c"}}).map(s=>s.subnet)'), ["10.1.0"])
        c = call(f"M.concentration({json.dumps(MAPPINGS)}, g=>g.vulnCount, 1)")
        self.assertEqual((c["total"], c["top"], c["share"], c["topN"]), (15, 12, 80, 1))
        self.assertEqual(call("M.concentration([], g=>g, 5)")["share"], 0)

    def test_vulnerability_groups(self):
        groups = [{"severity": "Critical", "assetCount": 4, "owners": ["Unowned"], "title": "Log4j", "cve": "CVE-1", "assetNames": ["a"]}, {"severity": "Low", "assetCount": 1, "owners": ["ana"], "title": "Misc", "cve": None, "assetNames": ["b"]}]
        self.assertEqual(call(f'M.filterVulnGroups({json.dumps(groups)}, {{sev:"", min:"2", owner:"", q:""}}).map(g=>g.title)'), ["Log4j"])
        self.assertEqual(call(f'M.filterVulnGroups({json.dumps(groups)}, {{sev:"", min:"", owner:"unowned", q:""}}).map(g=>g.title)'), ["Log4j"])


BLAST = [
    {"name": "a", "type": "unix-server", "ip": "1.1.1.1", "blast_radius_score": 90, "blast_radius_tier": "Critical", "kev_count": 1, "likelihood_score": 80, "blast_radius_factors": {"facing": "internet-facing", "matched_criticality_keyword": "payments"}},
    {"name": "b", "type": "application", "blast_radius_score": 40, "blast_radius_tier": "Medium", "kev_count": 0, "likelihood_score": None, "blast_radius_factors": {"facing": "internal"}},
    {"name": "c", "type": "application", "blast_radius_score": None, "blast_radius_tier": "Low", "kev_count": 0, "likelihood_score": 10, "blast_radius_factors": None},
]


@unittest.skipUnless(NODE, "node is not installed")
class BlastRadiusTests(unittest.TestCase):
    def names(self, search, immediate="[]"):
        return run_js(f'const st=M.parseFacets({json.dumps(search)},M.BLAST_SPEC); console.log(JSON.stringify(M.sortBlast(M.filterBlast({json.dumps(BLAST)}, st, new Set({immediate})), st.sort, st.dir).map(a=>a.name)));')

    def test_filter_and_sort(self):
        self.assertEqual(self.names(""), ["a", "b", "c"])
        self.assertEqual(self.names("?tier=Medium"), ["b"])
        self.assertEqual(self.names("?type=application&sort=name&dir=asc"), ["b", "c"])
        self.assertEqual(self.names("?facing=internal"), ["b"])
        self.assertEqual(self.names("?risk=true", '["c"]'), ["c"])
        self.assertEqual(self.names("?q=payments"), ["a"])

    def test_kpis(self):
        self.assertEqual(call(f'M.blastKpis({json.dumps(BLAST)}, ["a"])'), {"total": 3, "high": 1, "immediate": 1, "kevAssets": 1, "internet": 1})

    def test_scatter_is_bounded_and_ordered_by_blast_with_unknown_likelihood_at_zero(self):
        pts = call(f"M.scatterPoints({json.dumps(BLAST)}, {{max: 2, width: 200, height: 100, pad: 10}})")
        self.assertEqual([p["name"] for p in pts], ["a", "b"])
        self.assertTrue(all(10 <= p["x"] <= 190 and 10 <= p["y"] <= 90 for p in pts))
        self.assertEqual(pts[1]["likelihood"], 0)
        self.assertGreater(pts[0]["r"], pts[1]["r"])

    def test_coverage_summary(self):
        self.assertEqual(call('M.coverageSummary([{status:"available"},{status:"partial"},{status:"available"},{status:"???"}])'), {"available": 2, "partial": 1, "not_available": 0})


CHAINS = [
    {"asset_name": "a", "entry": [{"id": "E1", "title": "Phish", "technique_id": "T1566"}], "pivots": [{"id": "P1", "title": "SMB", "technique_id": "T1021"}, {"id": "P2", "title": "Token", "technique_id": "T1550"}], "impact": [{"id": "I1", "title": "Ransom", "technique_id": "T1486"}]},
    {"asset_name": "b", "entry": [{"id": "E2", "title": "RDP", "technique_id": "T1133"}], "pivots": [{"id": "P1", "title": "SMB", "technique_id": "T1021"}], "impact": [{"id": "I2", "title": "Wipe", "technique_id": "T1485"}, {"id": "I3", "title": "Leak", "technique_id": "T1041"}, {"id": "I5", "title": "Defame", "technique_id": "T1491"}]},
    {"asset_name": "c", "entry": [{"id": "E3", "title": "x", "technique_id": "T1"}], "pivots": [], "impact": [{"id": "I4", "title": "y", "technique_id": "T2"}]},
]


@unittest.skipUnless(NODE, "node is not installed")
class AttackChainTests(unittest.TestCase):
    def names(self, search):
        return run_js(f'console.log(JSON.stringify(M.filterChains({json.dumps(CHAINS)}, M.parseFacets({json.dumps(search)},M.CHAIN_SPEC)).map(c=>c.asset_name)));')

    def test_filter_and_sort(self):
        self.assertEqual(self.names(""), ["a", "b", "c"])
        self.assertEqual(self.names("?sort=size"), ["b", "a", "c"])
        self.assertEqual(self.names("?sort=asset"), ["a", "b", "c"])
        self.assertEqual(self.names("?pivot=true"), ["a", "b"])
        self.assertEqual(self.names("?q=wipe"), ["b"])

    def test_pivot_leaders_rank_the_pivot_in_the_most_chains(self):
        out = call(f"M.pivotLeaders({json.dumps(CHAINS)})")
        self.assertEqual([(p["id"], p["chains"], sorted(p["assets"])) for p in out], [("P1", 2, ["a", "b"]), ("P2", 1, ["a"])])

    def test_layout_links_entry_to_pivot_to_impact_or_entry_to_impact(self):
        full = call(f"M.chainLayout({json.dumps(CHAINS[0])})")
        self.assertEqual(len(full["nodes"]), 4)
        self.assertEqual(sorted((e["from"], e["to"]) for e in full["edges"]), [("E1", "P1"), ("E1", "P2"), ("P1", "I1"), ("P2", "I1")])
        self.assertTrue(all(0 <= n["x"] and n["x"] + n["w"] <= full["width"] and 0 <= n["y"] and n["y"] + n["h"] <= full["height"] for n in full["nodes"]))
        direct = call(f"M.chainLayout({json.dumps(CHAINS[2])})")
        self.assertEqual([(e["from"], e["to"]) for e in direct["edges"]], [("E3", "I4")])


PKGS = [
    {"dependency": {"package": "log4j-core", "version": "2.14", "ecosystem": "maven", "fixed_version": "2.17", "direct": True}, "findings": [{"id": "F1", "title": "RCE"}, {"id": "F2", "title": "DoS"}], "blast_radius": ["app-a", "app-b", "app-c"]},
    {"dependency": {"package": "lodash", "version": "4.1", "ecosystem": "npm", "fixed_version": None, "direct": False}, "findings": [{"id": "F2", "title": "DoS"}], "blast_radius": ["app-a"]},
]


@unittest.skipUnless(NODE, "node is not installed")
class DependencyTests(unittest.TestCase):
    def names(self, search):
        return run_js(f'const st=M.parseFacets({json.dumps(search)},M.DEP_SPEC); console.log(JSON.stringify(M.sortPackages(M.filterPackages({json.dumps(PKGS)}, st), st.sort, st.dir).map(p=>p.dependency.package)));')

    def test_filter_and_sort(self):
        self.assertEqual(self.names(""), ["log4j-core", "lodash"])
        self.assertEqual(self.names("?eco=npm"), ["lodash"])
        self.assertEqual(self.names("?fix=known"), ["log4j-core"])
        self.assertEqual(self.names("?fix=unknown"), ["lodash"])
        self.assertEqual(self.names("?kind=transitive"), ["lodash"])
        self.assertEqual(self.names("?kind=direct"), ["log4j-core"])
        self.assertEqual(self.names("?sort=package&dir=asc"), ["lodash", "log4j-core"])
        self.assertEqual(self.names("?q=rce"), ["log4j-core"])

    def test_kpis_count_distinct_findings(self):
        self.assertEqual(call(f"M.depKpis({json.dumps(PKGS)})"), {"packages": 2, "findings": 2, "fixable": 1, "radius": 4, "transitive": 1})

    def test_star_layout_puts_spokes_on_a_ring_and_counts_the_overflow(self):
        out = call('M.starLayout("pkg", Array.from({length: 20}, (_, i) => "c" + i), {size: 200, max: 6})')
        self.assertEqual((len(out["nodes"]), out["more"], out["centre"]["x"], out["centre"]["y"]), (6, 14, 100, 100))
        self.assertTrue(all(0 <= n["x"] <= 200 and 0 <= n["y"] <= 200 for n in out["nodes"]))
        self.assertEqual(call('M.starLayout("p", [])')["nodes"], [])


@unittest.skipUnless(NODE, "node is not installed")
class FirewallTests(unittest.TestCase):
    def test_filters(self):
        findings = [{"id": "FW1", "severity": "Critical", "device": "e1", "rule": "any-any", "title": "Any to any", "detail": ""}, {"id": "FW2", "severity": "Low", "device": "e2", "rule": "old", "title": "Unused", "detail": "no hits"}]
        self.assertEqual(call(f'M.filterFwFindings({json.dumps(findings)}, {{sev:"Critical", dev:"", q:""}}).map(x=>x.id)'), ["FW1"])
        self.assertEqual(call(f'M.filterFwFindings({json.dumps(findings)}, {{sev:"", dev:"e2", q:"hits"}}).map(x=>x.id)'), ["FW2"])
        rules = [{"rule": "a", "owner": "n", "device": "e1", "state": "overdue"}, {"rule": "b", "owner": None, "device": "e2", "state": "current"}]
        self.assertEqual(call(f'M.filterRecert({json.dumps(rules)}, {{state:"overdue", dev:"", q:""}}).map(x=>x.rule)'), ["a"])
        reqs = [{"status": "submitted", "justification": "load test", "requester": "ann", "request": {"sources": ["10.0.0.1"], "destinations": ["x"], "services": ["tcp/443"]}}, {"status": "approved", "justification": "other", "requester": "bob", "request": {"sources": [], "destinations": [], "services": []}}]
        self.assertEqual(call(f'M.filterRequests({json.dumps(reqs)}, {{status:"", q:"10.0.0.1"}}).map(x=>x.requester)'), ["ann"])
        self.assertEqual(call(f'M.filterRequests({json.dumps(reqs)}, {{status:"", q:"bob"}}).map(x=>x.requester)'), ["bob"])
        self.assertEqual(call(f'M.filterRequests({json.dumps(reqs)}, {{status:"approved", q:""}}).length'), 1)

    def test_severity_mix_ignores_unknown_values(self):
        self.assertEqual(call('M.fwSeverityMix([{severity:"Critical"},{severity:"Low"},{severity:"Odd"}])'), {"Critical": 1, "High": 0, "Medium": 0, "Low": 1})

    def test_device_tone(self):
        self.assertEqual(call("[10, 40, 69, 70, 99].map(M.deviceTone)"), ["good", "warn", "warn", "critical", "critical"])

    def test_recertification_rules_mirror_the_server(self):
        self.assertEqual(call('M.validateRecert({decision:"keep", note:""})'), "")
        self.assertNotEqual(call('M.validateRecert({decision:"remove", note:"x"})'), "")
        self.assertEqual(call('M.validateRecert({decision:"modify", note:"close port 3389"})'), "")
        self.assertNotEqual(call('M.validateRecert({decision:"shrug", note:"whatever"})'), "")

    def test_request_validation(self):
        ok = {"sources": "10.0.0.1, 10.0.1.0/24", "destinations": "10.1.1.9", "services": "tcp/9000", "justification": "needed for the test", "days": ""}
        self.assertEqual(call(f"M.validateFwRequest({json.dumps(ok)})"), "")
        for patch, valid in [({"sources": " , "}, False), ({"destinations": ""}, False), ({"services": ""}, False), ({"justification": "short"}, False), ({"days": "0"}, False), ({"days": "4000"}, False), ({"days": "30"}, True)]:
            self.assertEqual(call(f"M.validateFwRequest({json.dumps({**ok, **patch})})") == "", valid, patch)

    def test_rejection_needs_a_reason_and_lists_split_on_commas(self):
        self.assertNotEqual(call('M.validateRejection("no")'), "")
        self.assertEqual(call('M.validateRejection("too risky")'), "")
        self.assertEqual(call('M.splitList(" a, b ,, c ")'), ["a", "b", "c"])

    def test_risky_ports_lead_the_exposure_list(self):
        ports = [{"port": 443, "risky": False, "rules": [1, 2, 3]}, {"port": 3389, "risky": True, "rules": [1]}, {"port": 22, "risky": True, "rules": [1, 2]}]
        self.assertEqual(call(f"M.portLeaders({json.dumps(ports)}).map(p=>p.port)"), [22, 3389, 443])


CONTROLS = [
    {"id": 1, "asset_name": "web-01", "control_class": "edr", "name": "EDR agent", "state": "verified", "source": "crowdstrike"},
    {"id": 2, "asset_name": "WEB-*", "control_class": "waf", "name": "Edge WAF", "state": "claimed", "source": "manual"},
    {"id": 3, "asset_name": "db-01", "control_class": "edr", "name": "EDR agent", "state": "claimed", "source": "manual"},
]
CLASSES = {"edr": "Endpoint detection", "waf": "Web application firewall", "mfa": "Multi-factor"}


@unittest.skipUnless(NODE, "node is not installed")
class ControlsTests(unittest.TestCase):
    def test_filters_and_kpis(self):
        self.assertEqual(call(f'M.filterControls({json.dumps(CONTROLS)}, {{cls:"edr", state:"", q:""}}).map(c=>c.id)'), [1, 3])
        self.assertEqual(call(f'M.filterControls({json.dumps(CONTROLS)}, {{cls:"", state:"verified", q:""}}).map(c=>c.id)'), [1])
        self.assertEqual(call(f'M.filterControls({json.dumps(CONTROLS)}, {{cls:"", state:"", q:"manual db"}}).map(c=>c.id)'), [3])
        self.assertEqual(call(f"M.controlKpis({json.dumps(CONTROLS)}, {json.dumps(CLASSES)})"), {"total": 3, "verified": 1, "claimed": 2, "assets": 3, "classesUsed": 2, "classesTotal": 3})

    def test_class_coverage_lists_unused_classes_too(self):
        out = call(f"M.classCoverage({json.dumps(CONTROLS)}, {json.dumps(CLASSES)})")
        self.assertEqual([(c["key"], c["count"], c["verified"]) for c in out], [("edr", 2, 1), ("waf", 1, 0), ("mfa", 0, 0)])

    def test_validation(self):
        def v(**k):
            return call(f"M.validateControl({json.dumps(k)}, {json.dumps(CLASSES)})")
        self.assertEqual(v(asset_name="web-*", control_class="edr", name="EDR agent"), "")
        self.assertNotEqual(v(asset_name=" ", control_class="edr", name="EDR agent"), "")
        self.assertNotEqual(v(asset_name="a", control_class="nope", name="EDR agent"), "")
        self.assertNotEqual(v(asset_name="a", control_class="edr", name="x"), "")

    def test_optimistic_delete_and_restore_keep_the_order(self):
        out = run_js(f'const c={json.dumps(CONTROLS)}; const {{next,prev}}=M.removeControl(c,2); const back=M.restoreControl(next,prev); console.log(JSON.stringify({{n:next.map(x=>x.id), back:back.map(x=>x.id), none:M.removeControl(c,99).prev}}));')
        self.assertEqual(out, {"n": [1, 3], "back": [1, 2, 3], "none": None})


@unittest.skipUnless(NODE, "node is not installed")
class CompensatingControlTests(unittest.TestCase):
    def test_flags(self):
        f = {"severity": "Critical", "eol_status": {"status": "eol"}, "kev": {"listed": True}, "exploit_criteria_matches": [{"label": "RCE"}], "exception": {"id": "EX-1"}}
        out = call(f"M.ccFlags({json.dumps(f)})")
        self.assertEqual([x["code"] for x in out], ["eol", "zero-day", "exception"])
        self.assertEqual(out[0]["label"], "Critical + EOL")
        self.assertEqual(call('M.ccFlags({severity:"High", eol_status:{status:"eol"}})'), [])
        self.assertEqual(call('M.ccFlags({severity:"Critical", eol_status:{status:"eol-soon"}})')[0]["label"], "Critical + EOL soon")
        self.assertEqual(call("M.ccFlags({kev:{listed:true}, exploit_criteria_matches:[]})"), [])

    def test_filter(self):
        rows = [{"f": {"id": "F1", "cve": "CVE-1", "title": "a", "asset": {"name": "x"}, "compensating_controls": ["WAF rule"]}, "flags": [{"code": "eol"}], "groupLabel": "Windows"}, {"f": {"id": "F2", "title": "b", "asset": {"name": "y"}}, "flags": [], "groupLabel": "Unix"}]
        self.assertEqual(call(f'M.filterCc({json.dumps(rows)}, {{flag:"eol", group:"", q:""}}).map(r=>r.f.id)'), ["F1"])
        self.assertEqual(call(f'M.filterCc({json.dumps(rows)}, {{flag:"", group:"Unix", q:""}}).map(r=>r.f.id)'), ["F2"])
        self.assertEqual(call(f'M.filterCc({json.dumps(rows)}, {{flag:"", group:"", q:"waf"}}).map(r=>r.f.id)'), ["F1"])


@unittest.skipUnless(NODE, "node is not installed")
class OwnershipAndPolicyTests(unittest.TestCase):
    def test_owner_share_and_load_share(self):
        self.assertEqual(call("M.ownerShare({assigned: 2, team_only: 1, unowned: 1})"), {"total": 4, "assigned": 50, "team_only": 25, "unowned": 25})
        self.assertEqual(call("M.ownerShare({assigned: 0, team_only: 0, unowned: 0})")["assigned"], 0)
        self.assertEqual([u["share"] for u in call("M.loadShare([{open:10},{open:5},{open:0}])")], [100, 50, 0])
        self.assertEqual([u["share"] for u in call("M.loadShare([{open:0}])")], [0])

    def test_optimistic_removal_and_restore_of_an_urgent_finding(self):
        out = run_js('const l=[{id:"a"},{id:"b"}]; const {next,prev}=M.removeUrgent(l,"b"); console.log(JSON.stringify({n:next.map(x=>x.id), back:M.restoreUrgent(next,prev).map(x=>x.id)}));')
        self.assertEqual(out["n"], ["a"])
        self.assertEqual(sorted(out["back"]), ["a", "b"])

    def test_policy_summary_counts_overlap_and_empty_rules(self):
        rules = [{"rule_name": "r1", "matched_assets": ["a", "b"]}, {"rule_name": "r2", "matched_assets": ["b"]}, {"rule_name": "r3", "matched_assets": []}]
        self.assertEqual(call(f"M.policySummary({json.dumps(rules)})"), {"rules": 3, "matches": 3, "distinctAssets": 2, "empty": ["r3"], "overlap": 1})
        info = call('M.policyLineInfo("rules:\\n  - name: a\\n  - name: b\\n")')
        self.assertEqual((info["lines"], info["rules"]), (4, 2))


@unittest.skipUnless(NODE, "node is not installed")
class QuantumAndAiTests(unittest.TestCase):
    QR = [
        {"id": "F1", "cve": None, "title": "RSA 2048 key", "asset": {"name": "a"}, "quantum_readiness": {"category": "asymmetric-crypto", "migration_guidance": "ML-KEM"}},
        {"id": "F2", "cve": None, "title": "TLS 1.0", "asset": {"name": "a"}, "quantum_readiness": {"category": "legacy-protocol", "migration_guidance": "TLS 1.3"}},
        {"id": "F3", "cve": None, "title": "ECDSA", "asset": {"name": "b"}, "quantum_readiness": {"category": "asymmetric-crypto", "migration_guidance": ""}},
    ]

    def test_quantum_filter_and_by_asset(self):
        self.assertEqual(call(f'M.filterQuantum({json.dumps(self.QR)}, {{cat:"legacy-protocol", asset:"", q:""}}).map(x=>x.id)'), ["F2"])
        self.assertEqual(call(f'M.filterQuantum({json.dumps(self.QR)}, {{cat:"", asset:"b", q:""}}).map(x=>x.id)'), ["F3"])
        self.assertEqual(call(f'M.filterQuantum({json.dumps(self.QR)}, {{cat:"", asset:"", q:"ml-kem"}}).map(x=>x.id)'), ["F1"])
        self.assertEqual(call(f"M.quantumByAsset({json.dumps(self.QR)})"), [{"asset": "a", "asymmetric": 1, "legacy": 1}, {"asset": "b", "asymmetric": 1, "legacy": 0}])

    def test_timeline_places_today_between_the_marks(self):
        out = run_js('console.log(JSON.stringify(M.quantumTimeline({deprecated_by: 2030, disallowed_by: 2035}, new Date("2026-06-01"))));')
        self.assertTrue(0 < out["today"] < 100)
        self.assertEqual(out["end"], 2036)
        pos = [m["pos"] for m in out["marks"]]
        self.assertEqual(pos, sorted(pos))

    def test_ai_taxonomy(self):
        heat = [{"id": "A1", "count": 4, "atlas_tactic": "Execution"}, {"id": "A2", "count": 0, "atlas_tactic": "Impact"}, {"id": "A3", "count": 1, "atlas_tactic": "Zeta"}]
        vulns = [{"id": "A1", "name": "Prompt injection", "atlas_tactic": "Execution", "summary": "", "remediation": ""}, {"id": "A2", "name": "Model theft", "atlas_tactic": "Impact", "summary": "", "remediation": ""}]
        self.assertEqual(call(f"M.orderTactics({json.dumps(heat)})"), ["Execution", "Impact", "Zeta"])
        merged = call(f"M.mergeAi({json.dumps(vulns)}, {json.dumps(heat)})")
        self.assertEqual([v["count"] for v in merged], [4, 0])
        self.assertEqual(call(f'M.filterAi({json.dumps(merged)}, {{tactic:"", has:true, q:""}}).map(v=>v.id)'), ["A1"])
        self.assertEqual(call(f'M.filterAi({json.dumps(merged)}, {{tactic:"", has:false, q:"theft"}}).map(v=>v.id)'), ["A2"])
        self.assertEqual(call(f"M.aiKpis({json.dumps(merged)})"), {"categories": 2, "withFindings": 1, "findings": 4, "tactics": 2})
        self.assertEqual(call("[M.heatLevel(0,10), M.heatLevel(1,10), M.heatLevel(3,10), M.heatLevel(6,10), M.heatLevel(9,10), M.heatLevel(5,0)]"), [0, 1, 2, 3, 4, 1])


PAGES = ["assets", "assetMapping", "assetPolicy", "ownership", "infrastructure", "otVulnerabilities", "certificateVulnerabilities", "quantumReadiness", "firewall", "compensatingControls", "blastRadius", "attackPaths", "controls", "dependencies", "vulnerabilityMapping", "aiVulnerabilities"]
HUB_PAGES = {"infrastructure", "otVulnerabilities", "certificateVulnerabilities"}
ROUTES = {"assets": "/assets", "assetMapping": "/asset-mapping", "assetPolicy": "/asset-policy", "ownership": "/ownership", "infrastructure": "/infrastructure", "otVulnerabilities": "/ot-vulnerabilities",
          "certificateVulnerabilities": "/certificate-vulnerabilities", "quantumReadiness": "/quantum-readiness", "firewall": "/firewall", "compensatingControls": "/compensating-controls",
          "blastRadius": "/risk/blast-radius", "attackPaths": "/attack-paths", "controls": "/controls", "dependencies": "/dependencies", "vulnerabilityMapping": "/vulnerability-mapping", "aiVulnerabilities": "/ai-vulnerabilities"}


class RebuiltInfraPageContractTests(unittest.TestCase):
    """The router needs `title` and `render(container)` from every page module and the stylesheet has to be linked. The DOM itself was checked in a browser."""

    def src(self, name):
        return (JS / ("infraKit.js" if name == "infraKit" else f"pages/{name}.js")).read_text(encoding="utf-8")

    def test_every_page_keeps_the_page_contract(self):
        for name in PAGES:
            src = self.src(name)
            self.assertRegex(src, r"export const title = ", name)
            self.assertRegex(src, r"export async function render\(container", name)

    def test_every_page_cleans_up_after_itself(self):
        # the three hubs delegate to findingsHub(), which registers the cleanup and the refresh
        self.assertIn("onCleanup(", self.src("infraKit"))
        for name in PAGES:
            if name in HUB_PAGES:
                self.assertIn("findingsHub(", self.src(name), name)
            else:
                self.assertIn("onCleanup", self.src(name), f"{name} must register its cleanup")

    def test_pages_do_not_use_blocking_dialogs_or_inline_handlers(self):
        for name in PAGES + ["infraKit"]:
            src = self.src(name)
            for banned in ("window.confirm(", "window.prompt(", " onclick=", "javascript:"):
                self.assertFalse(banned in src, f"{name} uses {banned}")
            self.assertIsNone(re.search(r"(?<![.\w])(confirm|prompt|alert)\(", src), f"{name} calls a blocking dialog")

    def test_logic_has_no_dom_or_network(self):
        src = (JS / "infraLogic.js").read_text(encoding="utf-8")
        for banned in ("document.", "window.", "fetch(", "localStorage"):
            self.assertNotIn(banned, src)

    def test_stylesheet_is_linked_after_the_kit(self):
        html = (JS.parent / "index.html").read_text(encoding="utf-8")
        self.assertLess(html.index("/static/modules.css"), html.index("/static/infra.css"))

    def test_routes_are_unchanged(self):
        app = (JS / "app.js").read_text(encoding="utf-8")
        for name, path in ROUTES.items():
            self.assertIn(f"./pages/{name}.js", app)
            pattern = "^" + path.replace("/", "\\/") + "\\/?$"
            self.assertIn(pattern, app, path)

    def test_every_api_call_exists(self):
        api = (JS / "api.js").read_text(encoding="utf-8")
        defined = set(re.findall(r"^\s{2}([A-Za-z0-9_]+):", api, re.M))
        for name in PAGES + ["infraKit"]:
            for called in set(re.findall(r"\bapi\.([A-Za-z0-9_]+)\(", self.src(name))):
                self.assertIn(called, defined, f"{name} calls api.{called}()")


if __name__ == "__main__":
    unittest.main()
