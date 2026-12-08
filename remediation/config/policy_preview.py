"""Read-only "what would change" previews for the policy studios (priority rules, remediation policy).

Nothing here writes a file. Each function takes the saved rules, a candidate rules document (parsed from text the person is editing and has not saved), and the
findings, scores the findings both ways with the real engines and reports how many move. The studios show this before an administrator saves, so a tier or
policy change is never a surprise on the live queue.
"""
from collections import Counter

from remediation.config import priority_engine, remediation_policy_engine

PRIORITY_ORDER = priority_engine.PRIORITY_ORDER
REQUIRED_PRIORITY_KEYS = ("sla_days", "severity_weights", "asset_criticality_keywords", "asset_type_weights", "priority_thresholds", "kev_override", "epss_escalation")
POLICY_FIELDS = ("change_type", "cadence", "auto_remediate", "downtime_expected", "requires_approval_group", "rollout_profile", "domain")
MAX_EXAMPLES = 8


def priority_problems(rules):
    """Why a candidate document cannot be used by the priority engine (an empty list means it can)."""
    if not isinstance(rules, dict):
        return ["The document is not a mapping of settings."]
    problems = [f"Missing section: {key}" for key in REQUIRED_PRIORITY_KEYS if key not in rules]
    sla = rules.get("sla_days")
    if isinstance(sla, dict):
        for tier in PRIORITY_ORDER:
            value = sla.get(tier)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                problems.append(f"sla_days.{tier} must be a positive number of days")
    thresholds = rules.get("priority_thresholds")
    if isinstance(thresholds, dict):
        for tier in PRIORITY_ORDER:
            if not isinstance(thresholds.get(tier), (int, float)) or isinstance(thresholds.get(tier), bool):
                problems.append(f"priority_thresholds.{tier} must be a number")
    return problems


def _tiers(findings, rules, risk_tier_by_asset):
    out = {}
    for f in findings:
        result = priority_engine.compute_priority(f, rules)
        sla = priority_engine.compute_sla(f, result["priority"], rules, asset_risk_tier=(risk_tier_by_asset or {}).get((f.get("asset") or {}).get("name")))
        out[f.get("id")] = (result["priority"], bool(sla.get("breached")))
    return out


def priority_impact(findings, current_rules, candidate_rules, risk_tier_by_asset=None):
    """How the findings would move between priority tiers (and how many SLA breaches appear or go) if candidate_rules replaced current_rules."""
    before = _tiers(findings, current_rules, risk_tier_by_asset)
    after = _tiers(findings, candidate_rules, risk_tier_by_asset)
    moves = Counter()
    examples = []
    for f in findings:
        a, b = before[f.get("id")][0], after[f.get("id")][0]
        if a != b:
            moves[f"{a} -> {b}"] += 1
            if len(examples) < MAX_EXAMPLES:
                examples.append({"id": f.get("id"), "title": f.get("title"), "asset": (f.get("asset") or {}).get("name"), "from": a, "to": b})
    return {
        "total": len(findings),
        "changed": sum(moves.values()),
        "by_tier_before": {t: sum(1 for v in before.values() if v[0] == t) for t in reversed(PRIORITY_ORDER)},
        "by_tier_after": {t: sum(1 for v in after.values() if v[0] == t) for t in reversed(PRIORITY_ORDER)},
        "moves": dict(sorted(moves.items(), key=lambda kv: -kv[1])),
        "sla_breached_before": sum(1 for v in before.values() if v[1]),
        "sla_breached_after": sum(1 for v in after.values() if v[1]),
        "examples": examples,
    }


def policy_problems(rules):
    if not isinstance(rules, dict):
        return ["The document is not a mapping of settings."]
    problems = []
    policies = rules.get("policies")
    if not isinstance(policies, dict) or not policies:
        return ["Missing section: policies"]
    if "default" not in policies:
        problems.append("policies needs a default entry: findings that match no domain use it")
    for name, entry in policies.items():
        if not isinstance(entry, dict):
            problems.append(f"policies.{name} must be a mapping")
            continue
        for key in ("change_type", "cadence"):
            if key not in entry:
                problems.append(f"policies.{name} is missing {key}")
        if entry.get("change_type") not in (None, "standard", "normal", "emergency"):
            problems.append(f"policies.{name}.change_type must be standard, normal or emergency")
    return problems


def _policy_view(finding, rules, ownership):
    asset_name = (finding.get("asset") or {}).get("name")
    entry = (ownership or {}).get(asset_name) or {}
    p = remediation_policy_engine.policy_for_finding(finding, rules=rules, environment=entry.get("environment"), asset_remediation_schedule=entry.get("remediation_schedule"))
    return {k: p.get(k) for k in POLICY_FIELDS}


def policy_impact(findings, current_rules, candidate_rules, ownership=None):
    """How many findings get a different change type, cadence, approval rule or rollout if candidate_rules replaced current_rules, per domain and per field."""
    by_field = Counter()
    by_domain = Counter()
    examples = []
    changed = 0
    auto_before = auto_after = 0
    for f in findings:
        a = _policy_view(f, current_rules, ownership)
        b = _policy_view(f, candidate_rules, ownership)
        auto_before += 1 if a["auto_remediate"] else 0
        auto_after += 1 if b["auto_remediate"] else 0
        diff = [k for k in POLICY_FIELDS if a[k] != b[k]]
        if not diff:
            continue
        changed += 1
        by_domain[b["domain"] or "default"] += 1
        for k in diff:
            by_field[k] += 1
        if len(examples) < MAX_EXAMPLES:
            examples.append({"id": f.get("id"), "title": f.get("title"), "asset": (f.get("asset") or {}).get("name"),
                             "changes": [{"field": k, "from": a[k], "to": b[k]} for k in diff]})
    return {"total": len(findings), "changed": changed, "by_field": dict(by_field), "by_domain": dict(by_domain),
            "auto_remediate_before": auto_before, "auto_remediate_after": auto_after, "examples": examples}
