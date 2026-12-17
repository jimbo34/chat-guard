"""Chat Guard vault core — encrypt chat history at rest, scrub plaintext.

Pure stdlib + `cryptography` (no FastAPI imports) so it can be exercised
standalone. All DB work happens against the gateway's SQLite file; WAL mode
lets us share it with the running gateway.

Threat model: protects against disk-level snooping (forensics, backups,
cloud sync, other Windows users). While a chat is actively used its rows are
plaintext in state.db — that is inherent to any local-agent setup.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"HCGRD01"
_PAYLOAD_VERSION = 1
_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024

_VAULT_TITLE = "\U0001f512 Vaulted"


class VaultAuthError(ValueError):
    """Wrong password (or a corrupted vault file)."""


class VaultNotFoundError(LookupError):
    """No vault exists for the given session."""


def _json_default(obj):
    if isinstance(obj, (bytes, bytearray)):
        return {"__cg_b64__": base64.b64encode(bytes(obj)).decode("ascii")}
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _json_restore(obj):
    if isinstance(obj, dict):
        if set(obj) == {"__cg_b64__"}:
            return base64.b64decode(obj["__cg_b64__"])
        return {k: _json_restore(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_restore(v) for v in obj]
    return obj


# --------------------------------------------------------------------------
# crypto
# --------------------------------------------------------------------------

def _derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )


def encrypt_blob(plaintext: bytes, password: str, aad: bytes) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ct = AESGCM(_derive_key(password, salt)).encrypt(nonce, plaintext, aad)
    return MAGIC + salt + nonce + ct


def decrypt_blob(blob: bytes, password: str, aad: bytes) -> bytes:
    if len(blob) < len(MAGIC) + 28 or not blob.startswith(MAGIC):
        raise VaultAuthError("not a Chat Guard vault file")
    cut = len(MAGIC)
    salt, nonce, ct = blob[cut:cut + 16], blob[cut + 16:cut + 28], blob[cut + 28:]
    try:
        return AESGCM(_derive_key(password, salt)).decrypt(nonce, ct, aad)
    except Exception as exc:  # InvalidTag etc.
        raise VaultAuthError("wrong password or corrupted vault") from exc


# --------------------------------------------------------------------------
# paths / index
# --------------------------------------------------------------------------

def _vault_dir(db_path: Path) -> Path:
    return Path(db_path).parent / "vault"


def _index_path(db_path: Path) -> Path:
    return _vault_dir(db_path) / "index.json"


def _read_index(db_path: Path) -> dict:
    try:
        data = json.loads(_index_path(db_path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_index(db_path: Path, index: dict) -> None:
    d = _vault_dir(db_path)
    d.mkdir(parents=True, exist_ok=True)
    tmp = _index_path(db_path).with_name(_index_path(db_path).name + ".tmp")
    tmp.write_text(json.dumps(index, indent=1), encoding="utf-8")
    os.replace(tmp, _index_path(db_path))


def status(db_path: Path) -> dict:
    """Metadata about existing vaults (no plaintext, no titles)."""
    return {"vaults": _read_index(db_path), "db": str(db_path)}


# --------------------------------------------------------------------------
# db helpers
# --------------------------------------------------------------------------

def _connect(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None)
    con.execute("PRAGMA busy_timeout = 30000")
    return con


def _columns(con: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]


def _rebuild_fts(con: sqlite3.Connection) -> None:
    """The FTS indexes are derived from `messages`; rebuilding drops any
    stale entries left behind by the bulk delete."""
    for t in ("messages_fts", "messages_fts_trigram"):
        try:
            if con.execute(
                "SELECT 1 FROM sqlite_master WHERE name = ?", (t,)
            ).fetchone():
                con.execute(f'INSERT INTO "{t}"("{t}") VALUES(\'rebuild\')')
        except Exception:
            pass  # a missing/odd FTS setup must not block the vault


def _scrub_request_dumps(db_path: Path, session_id: str) -> int:
    d = Path(db_path).parent / "sessions"
    if not d.is_dir():
        return 0
    n = 0
    for f in d.glob(f"request_dump_{session_id}_*.json"):
        try:
            f.unlink()
            n += 1
        except OSError:
            pass
    return n


def _scrub_sessions_json(db_path: Path, session_id: str) -> int:
    p = Path(db_path).parent / "sessions" / "sessions.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    doomed = [
        k for k, v in data.items()
        if isinstance(v, dict) and v.get("session_id") == session_id
    ]
    if not doomed:
        return 0
    for k in doomed:
        data.pop(k, None)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, p)
    return len(doomed)


# --------------------------------------------------------------------------
# prompt history (.hermes_history) — the Desktop composer's ghost-text source
# --------------------------------------------------------------------------

def _hermes_root(db_path: Path) -> Path:
    parent = Path(db_path).parent
    if parent.name == "profiles":
        return parent.parent
    return parent


def history_files(db_path: Path) -> list:
    """Every .hermes_history file: the root home plus each profile home."""
    root = _hermes_root(db_path)
    out, seen = [], set()
    cands = [root / ".hermes_history"]
    prof = root / "profiles"
    if prof.is_dir():
        try:
            for p in sorted(prof.iterdir()):
                if p.is_dir():
                    cands.append(p / ".hermes_history")
        except OSError:
            pass
    for c in cands:
        key = str(c).lower()
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _state_pin(db_path: Path):
    try:
        data = json.loads(
            (Path(db_path).parent / "chat-guard-state.json").read_text(encoding="utf-8")
        )
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    pin = data.get("pin")
    return pin if isinstance(pin, str) and pin else None


def check_pin(db_path: Path, password) -> bool:
    """True when `password` matches the PIN stored in the state shadow file."""
    pin = _state_pin(db_path)
    return bool(pin) and password == pin


def _message_text(content) -> str:
    """Plain text of a message content cell (string or JSON parts)."""
    if content is None:
        return ""
    if isinstance(content, (bytes, bytearray)):
        try:
            content = content.decode("utf-8")
        except Exception:
            return ""
    if not isinstance(content, str):
        return ""
    s = content.strip()
    if not s or not s.startswith(("{", "[")):
        return s
    try:
        data = json.loads(s)
    except Exception:
        return s
    parts = []

    def walk(x):
        if isinstance(x, dict):
            if isinstance(x.get("text"), str):
                parts.append(x["text"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(data)
    joined = "\n".join(p for p in parts if p.strip()).strip()
    return joined or s


def session_prompts(db_path: Path, session_id: str) -> list:
    """User-typed prompts of one session (before they are scrubbed)."""
    con = _connect(db_path)
    try:
        rows = con.execute(
            "SELECT content FROM messages WHERE session_id = ? AND role = 'user'",
            (session_id,),
        ).fetchall()
    finally:
        con.close()
    out = []
    for (content,) in rows:
        text = _message_text(content)
        if text:
            out.append(text)
    return out


def _target_lines(prompts) -> set:
    targets = set()
    for p in prompts or []:
        s = (p or "").strip()
        if not s:
            continue
        targets.add(s)
        if "\n" in s:
            for line in s.splitlines():
                t = line.strip()
                if t:
                    targets.add(t)
    return targets


def history_status(db_path: Path) -> dict:
    """Metadata about the prompt-history files (paths + entry counts only,
    never the prompt text itself)."""
    out = []
    for f in history_files(db_path):
        entries = 0
        if f.exists():
            try:
                entries = sum(
                    1 for line in f.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
            except OSError:
                entries = -1
        out.append({"path": str(f), "entries": entries})
    return {"files": out}


def purge_history(db_path: Path, prompts=None) -> dict:
    """Remove prompts (or everything when prompts is None) from every
    .hermes_history file. Line-based: the file stores one entry per line,
    so multi-line prompts are matched line by line. Returns per-file counts."""
    targets = None if prompts is None else _target_lines(prompts)
    removed = {}
    for f in history_files(db_path):
        if not f.exists():
            continue
        try:
            raw = f.read_text(encoding="utf-8")
        except OSError:
            continue
        lines = raw.splitlines()
        kept = [] if targets is None else [l for l in lines if l.strip() not in targets]
        n = len(lines) - len(kept)
        if n == 0:
            continue
        tmp = f.with_name(f.name + ".cg-tmp")
        try:
            tmp.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
            os.replace(tmp, f)
            removed[str(f)] = n
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
    return {"files": removed, "total": sum(removed.values())}


# --------------------------------------------------------------------------
# vault / unvault
# --------------------------------------------------------------------------

def vault_session(db_path: Path, session_id: str, password: str) -> dict:
    """Encrypt a session's history into a vault file, then scrub every
    plaintext trace from the database and side files."""
    db_path = Path(db_path)
    con = _connect(db_path)
    try:
        session_cols = _columns(con, "sessions")
        quoted_s = ", ".join(f'"{c}"' for c in session_cols)
        row = con.execute(
            f'SELECT {quoted_s} FROM sessions WHERE id = ?',
            (session_id,),
        ).fetchone()
        if row is None:
            raise VaultNotFoundError(f"no such session: {session_id}")
        session = dict(zip(session_cols, row))

        msg_cols = _columns(con, "messages")
        quoted = ", ".join(f'"{c}"' for c in msg_cols)
        msgs = [
            dict(zip(msg_cols, r))
            for r in con.execute(
                f'SELECT {quoted} FROM messages WHERE session_id = ? ORDER BY id',
                (session_id,),
            )
        ]
        # Captured before the scrub: the composer ghost-completes from
        # .hermes_history, so vaulting must also drop these prompts there.
        prompts = [
            _message_text(m.get("content"))
            for m in msgs
            if m.get("role") == "user"
        ]
        prompts = [p for p in prompts if p]

        payload = {
            "version": _PAYLOAD_VERSION,
            "session_id": session_id,
            "vaulted_at": time.time(),
            "session": session,
            "messages": msgs,
        }
        blob = encrypt_blob(
            json.dumps(payload, ensure_ascii=False, default=_json_default).encode("utf-8"),
            password,
            session_id.encode("utf-8"),
        )

        vd = _vault_dir(db_path)
        vd.mkdir(parents=True, exist_ok=True)
        vault_file = vd / f"{session_id}.vault"
        tmp = vault_file.with_name(vault_file.name + ".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, vault_file)

        # --- scrub ---
        con.execute("BEGIN")
        removed = con.execute(
            "DELETE FROM messages WHERE session_id = ?", (session_id,)
        ).rowcount
        con.execute(
            "DELETE FROM sessions_change_journal WHERE session_id = ?",
            (session_id,),
        )
        con.execute(
            "UPDATE sessions SET title = ?, display_name = ?, "
            "title_source = 'chat-guard' WHERE id = ?",
            (_VAULT_TITLE, _VAULT_TITLE, session_id),
        )
        con.execute("COMMIT")
        _rebuild_fts(con)
        con.execute("VACUUM")  # rewrites the file; freed pages are gone
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()

    dumps = _scrub_request_dumps(db_path, session_id)
    mirror = _scrub_sessions_json(db_path, session_id)
    hist = purge_history(db_path, prompts) if prompts else {"files": {}, "total": 0}

    index = _read_index(db_path)
    index[session_id] = {
        "messages": removed,
        "bytes": len(blob),
        "vaultedAt": time.time(),
    }
    _write_index(db_path, index)

    return {
        "messages": removed,
        "bytes": len(blob),
        "requestDumps": dumps,
        "mirrorEntries": mirror,
        "historyPurged": hist["total"],
    }


def unvault_session(db_path: Path, session_id: str, password: str) -> dict:
    """Decrypt the vault and restore the messages; removes the vault file
    only after a successful restore."""
    db_path = Path(db_path)
    vault_file = _vault_dir(db_path) / f"{session_id}.vault"
    if not vault_file.exists():
        raise VaultNotFoundError(f"no vault for session: {session_id}")
    blob = vault_file.read_bytes()
    payload = _json_restore(
        json.loads(decrypt_blob(blob, password, session_id.encode("utf-8")))
    )
    if payload.get("session_id") != session_id:
        raise VaultAuthError("vault does not belong to this session")

    con = _connect(db_path)
    try:
        cur_cols = set(_columns(con, "messages"))
        inserted = 0
        con.execute("BEGIN")
        for m in payload.get("messages", []):
            cols = [c for c in m if c in cur_cols]
            if "id" not in cols:
                continue
            quoted = ", ".join(f'"{c}"' for c in cols)
            marks = ", ".join("?" for _ in cols)
            con.execute(
                f'INSERT OR REPLACE INTO messages ({quoted}) VALUES ({marks})',
                [m[c] for c in cols],
            )
            inserted += 1

        s = payload.get("session") or {}
        con.execute(
            "UPDATE sessions SET title = ?, display_name = ?, title_source = ? "
            "WHERE id = ?",
            (
                s.get("title"),
                s.get("display_name"),
                s.get("title_source") or "auto",
                session_id,
            ),
        )
        n_active = con.execute(
            "SELECT count(*) FROM messages WHERE session_id = ? AND active = 1",
            (session_id,),
        ).fetchone()[0]
        con.execute(
            "UPDATE sessions SET message_count = ? WHERE id = ?",
            (n_active, session_id),
        )
        con.execute("COMMIT")
        _rebuild_fts(con)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()

    os.remove(vault_file)
    index = _read_index(db_path)
    index.pop(session_id, None)
    _write_index(db_path, index)
    return {"messages": inserted}


def verify_password(db_path: Path, session_id: str, password: str) -> bool:
    """True if the password opens the existing vault (no data written)."""
    vault_file = _vault_dir(Path(db_path)) / f"{session_id}.vault"
    if not vault_file.exists():
        return False
    try:
        decrypt_blob(vault_file.read_bytes(), password, session_id.encode("utf-8"))
        return True
    except VaultAuthError:
        return False
