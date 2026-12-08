"""First-run setup checklist for the Home page.

`build_checklist(facts, is_admin)` is pure: it takes plain facts (counts and booleans read by the route) and returns the steps with their real state, so each
step says what was observed and where to go next. Nothing here reads a secret value, only whether one is set. A step is "done" only on evidence; an unknown
fact is reported as not done, never guessed.
"""

# (id, title, admin_only, href, how to finish it)
_STEPS = [
    ("connections", "Add a connection", True, "/connections", "Store a scanner or asset-source connection so findings arrive without a manual import."),
    ("first_scan", "Ingest a first scan", False, "/queue", "Run a sync, upload a scanner export or push findings through the API."),
    ("owners", "Set asset owners", False, "/ownership", "Record an owner or team on your assets so findings are routed to a person."),
    ("teams", "Create a team", True, "/admin/people", "Teams scope what non-admins see and receive routed work."),
    ("session_secret", "Set a stable session secret", True, "/admin", "Without QUANTA_SESSION_SECRET every restart signs everyone out."),
    ("sso", "Configure single sign-on (optional)", True, "/admin", "Set the four OIDC variables to show the SSO button; local sign-in keeps working."),
    ("backup", "Take a backup", True, "/admin", "Run `quanta-admin backup` and keep the zip somewhere safe."),
]


def _n(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def build_checklist(facts, is_admin):
    f = facts or {}
    findings, sim = _n(f.get("findings")), _n(f.get("simulated_assets"))
    state = {
        "connections": (_n(f.get("connections")) > 0, f"{_n(f.get('connections'))} connection(s) stored"),
        "first_scan": (findings > 0, f"{findings} finding(s) in the queue" + (f"; {sim} simulated asset(s) are among the assets" if sim else "")),
        "owners": (_n(f.get("owned_assets")) > 0, f"{_n(f.get('owned_assets'))} asset(s) with an owner or team"),
        "teams": (_n(f.get("teams")) > 0, f"{_n(f.get('teams'))} team(s) defined"),
        "session_secret": (bool(f.get("session_secret")), "Set" if f.get("session_secret") else "Random per process"),
        "sso": (bool(f.get("sso")), "Configured" if f.get("sso") else "Not configured"),
        "backup": (bool(f.get("backup_found")), "A backup file was found" if f.get("backup_found") else "No backup file found where Quanta looks"),
    }
    steps = []
    for sid, title, admin_only, href, how in _STEPS:
        if admin_only and not is_admin:
            continue
        done, note = state[sid]
        steps.append({"id": sid, "title": title, "done": done, "detail": note, "href": href, "how": how, "optional": sid == "sso"})
    required = [s for s in steps if not s["optional"]]
    return {"steps": steps, "done": sum(1 for s in required if s["done"]), "total": len(required), "is_admin": bool(is_admin)}
