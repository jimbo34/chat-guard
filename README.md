# Chat Guard

PIN-lock sensitive chats in the Hermes desktop app and vault them at rest
(AES-256-GCM) with plaintext scrubbing.

Chat Guard is a Desktop plugin. It adds:

- **Lock / unlock** any chat with a PIN. Locked chats show an opaque cover
  over the transcript and a lock glyph in their sidebar row, and re-lock on
  every restart.
- **Vault** a chat: its messages are encrypted (AES-256-GCM, scrypt-derived
  key) and the plaintext rows are scrubbed from the session store.
- A **status-bar chip** for PIN management (set/change PIN, unlock all) and
  palette commands plus a `mod+shift+l` lock/unlock keybind.

## How it works

- The Python half (`dashboard/plugin_api.py`) is an HTTP-only router mounted
  by the gateway at `/api/plugins/chat-guard/`. The desktop plugin talks to it
  through `ctx.rest`. It registers no tools, hooks or middleware.
- The desktop half (`desktop/plugin.js`) extends the app only through the
  plugin SDK: the chat overlay area (the PIN cover), the session row trailing
  slot (the lock glyph), the status bar, the ⌘K palette and keybinds. It does
  not read or restyle the app's DOM.
- Lock/PIN state is persisted with the SDK's plugin-scoped storage
  (`ctx.storage`, keys under `hermes.plugin.chat-guard.`).
- Vault data lives under the Hermes home directory, next to the session
  database (`vault/` subdirectory: `index.json` plus encrypted payloads).

## Disclosure

- **Network:** none beyond the local gateway. No third-party services, no
  telemetry.
- **Stored data:** encrypted vault payloads and an index file under the
  Hermes home; the PIN is stored through the SDK's plugin storage. Chat
  contents are only stored in plaintext while a chat is not vaulted.
- **Dependencies:** `cryptography>=42,<51` (AESGCM only; API stable since
  cryptography 2.x, tested against 50.0.2 which Hermes core pins).
- **Unattended runs:** nothing waits on a person at startup; the PIN prompt
  appears only in the UI when an unlocked chat is opened.

## Requirements

Hermes with the Desktop plugin SDK (chat overlay area and `SESSION_ROW_AREAS`
row decoration slots). Designed against current Hermes (v1.0.x) and the
current desktop app.