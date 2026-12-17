"""Chat Guard dashboard API — vault endpoints consumed by the desktop plugin.

Mounted by the gateway at /api/plugins/chat-guard; the desktop half reaches
it with ctx.rest('/vault', ...).
"""

from __future__ import annotations

import importlib.util
import json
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


# ---------------------------------------------------------------------------
# Prompt history (.hermes_history) — the Desktop composer's ghost-text source.
# Purge is PIN-gated: the password must match the PIN in the state shadow.
# ---------------------------------------------------------------------------

@router.get("/history")
async def get_history() -> dict:
    db = _db_path()
    return await run_in_threadpool(_core.history_status, db)


@router.post("/history/purge")
async def post_history_purge(request: Request) -> dict:
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="object required")
    password = body.get("password")
    session_id = body.get("sessionId")
    db = _db_path()
    if not _core.check_pin(db, password):
        raise HTTPException(
            status_code=401,
            detail="a matching PIN is required to purge prompt history",
        )
    if session_id is None:
        result = await run_in_threadpool(_core.purge_history, db, None)
    else:
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise HTTPException(status_code=400, detail="sessionId missing or invalid")
        prompts = await run_in_threadpool(_core.session_prompts, db, session_id)
        if not prompts:
            result = {"files": {}, "total": 0, "prompts": 0}
        else:
            result = await run_in_threadpool(_core.purge_history, db, prompts)
            result["prompts"] = len(prompts)
    return {"ok": True, **result}


# ---------------------------------------------------------------------------
# State shadow — file-backed persistence for the desktop plugin's lock/PIN
# state. The desktop half treats this file as the source of truth when it
# exists (its localStorage writes may be lost on restart), and reconciles
# from it on plugin load.
# ---------------------------------------------------------------------------

_STATE_LIST_KEYS = ("lockedRuntime", "lockedStored")


def _filter_state(data: dict) -> dict:
    """Keep only well-formed Chat Guard state fields (used on read and write)."""
    out: dict = {}
    if isinstance(data.get("pin"), str) and data["pin"]:
        out["pin"] = data["pin"][:256]
    for key in _STATE_LIST_KEYS:
        value = data.get(key)
        if isinstance(value, list):
            out[key] = [x for x in value if isinstance(x, str)][:500]
    value = data.get("hiddenTitles")
    if isinstance(value, list):
        items = []
        for item in value[:200]:
            if (
                isinstance(item, dict)
                and isinstance(item.get("id"), str)
                and isinstance(item.get("titles"), list)
            ):
                items.append(
                    {
                        "id": item["id"][:128],
                        "titles": [
                            str(t) for t in item["titles"] if isinstance(t, str)
                        ][:50],
                    }
                )
        out["hiddenTitles"] = items
    return out


def _state_path(db: Path) -> Path:
    return db.parent / "chat-guard-state.json"


def _read_state(db: Path) -> dict:
    path = _state_path(db)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return _filter_state(data)


def _write_state(db: Path, state: dict) -> None:
    path = _state_path(db)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


@router.get("/state")
async def get_state() -> dict:
    db = _db_path()
    return await run_in_threadpool(_read_state, db)


@router.post("/state")
async def post_state(request: Request) -> dict:
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="state object required")
    db = _db_path()
    clean = _filter_state(body)
    await run_in_threadpool(_write_state, db, clean)
    return {"ok": True}
