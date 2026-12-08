"""Read-only route behind the Home page's first-run checklist: GET /api/onboarding.

Signed-in users only. It reports counts and whether a secret is set, never a secret value. A non-administrator gets only the steps that are theirs to do."""
import os
from pathlib import Path

from fastapi import APIRouter, Depends

import data as dashboard_data
from auth import oidc, rbac
from remediation import onboarding
from remediation.assignments import store as assignments_store
from remediation.connections import store as connections_store
from remediation.inventory import asset_inventory

REPO_ROOT = Path(__file__).resolve().parent.parent


def _safe(fn, default):
    try:
        return fn()
    except Exception:  # a failed read counts as "not done", never as a 500 on the Home page
        return default


def _backup_found():
    dirs = [Path(os.environ["QUANTA_BACKUP_DIR"])] if os.environ.get("QUANTA_BACKUP_DIR") else []
    dirs.append(REPO_ROOT / "backups")
    return any(d.is_dir() and any(d.glob("quanta-backup-*.zip")) for d in dirs)


def collect_facts():
    ownership = _safe(asset_inventory.load_ownership, {})
    return {
        "connections": len(_safe(connections_store.list_connections, [])),
        "findings": len(_safe(dashboard_data.load_remediation_findings, [])),
        "simulated_assets": _safe(asset_inventory.count_simulated_assets, 0),
        "owned_assets": sum(1 for v in ownership.values() if v.get("owner") or v.get("team")),
        "teams": len(_safe(assignments_store.load_teams, [])),
        "session_secret": bool(os.environ.get("QUANTA_SESSION_SECRET")),
        "sso": oidc.is_configured(),
        "backup_found": _backup_found(),
    }


def build_router():
    r = APIRouter()

    @r.get("/api/onboarding")
    def api_onboarding(user: dict = Depends(rbac.require_login)):
        return onboarding.build_checklist(collect_facts(), user.get("role") == "admin")

    return r
