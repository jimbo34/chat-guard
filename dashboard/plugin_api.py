"""Chat Guard dashboard API — vault endpoints consumed by the desktop plugin.

Mounted by the gateway at /api/plugins/chat-guard; the desktop half reaches
it with ctx.rest('/vault', ...).
"""

from __future__ import annotations

import importlib.util
import os
import re
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool


def _load_sibling(suffix: str, filename: str):
    """Load a sibling dashboard module by path (core imports plugin_api.py standalone)."""
    mod_name = f"{__name__}_{suffix}"
    path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {filename} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise
    return module


_core = _load_sibling("vault_core", "vault_core.py")

router = APIRouter()

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _db_path() -> Path:
    """Resolve the gateway's state.db. Runs inside the gateway process, so
    hermes_constants is normally importable; the fallbacks keep standalone
    tests working."""
    try:
        from hermes_constants import get_hermes_home, get_default_hermes_root

        home = get_hermes_home()
        try:
            root = get_default_hermes_root(home=home)
        except Exception:
            root = home
        for cand in (root, home):
            if (cand / "state.db").exists():
                return cand / "state.db"
        return root / "state.db"
    except Exception:
        pass
    env = os.environ.get("HERMES_HOME")
    if env:
        return Path(env) / "state.db"
    return Path.home() / ".hermes" / "state.db"


def _validate(body: dict) -> tuple[str, str]:
    session_id = body.get("sessionId")
    password = body.get("password")
    if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
        raise HTTPException(status_code=400, detail="sessionId missing or invalid")
    if not isinstance(password, str) or len(password) < 4:
        raise HTTPException(
            status_code=400, detail="password must be a string of 4+ characters"
        )
    return session_id, password


@router.get("/status")
async def get_status() -> dict:
    db = _db_path()
    if not db.exists():
        raise HTTPException(status_code=404, detail=f"state.db not found at {db}")
    return await run_in_threadpool(_core.status, db)


@router.post("/vault")
async def post_vault(request: Request) -> dict:
    body = await request.json()
    session_id, password = _validate(body)
    db = _db_path()
    try:
        result = await run_in_threadpool(_core.vault_session, db, session_id, password)
    except _core.VaultNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, **result}


@router.post("/unvault")
async def post_unvault(request: Request) -> dict:
    body = await request.json()
    session_id, password = _validate(body)
    db = _db_path()
    try:
        result = await run_in_threadpool(_core.unvault_session, db, session_id, password)
    except _core.VaultNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except _core.VaultAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, **result}


@router.post("/verify")
async def post_verify(request: Request) -> dict:
    body = await request.json()
    session_id, password = _validate(body)
    db = _db_path()
    ok = await run_in_threadpool(_core.verify_password, db, session_id, password)
    return {"ok": ok}


# State persistence for the desktop half is the SDK's own plugin-scoped
# storage (ctx.storage, keys under `hermes.plugin.chat-guard.`); the backend
# keeps no state of its own.
