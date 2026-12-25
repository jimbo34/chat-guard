# Chat Guard

PIN-lock sensitive chats in the Hermes desktop app.

Chat Guard is a Desktop plugin. It adds:

- **Lock / unlock** any chat with a PIN. Locked chats show an opaque cover
  over the transcript and a lock glyph in their sidebar row, and re-lock on
  every restart.
- A **status-bar chip** for PIN management (set/change PIN, unlock all) and
  palette commands plus a `mod+shift+l` lock/unlock keybind.

## How it works

- The desktop half (`desktop/plugin.js`) extends the app only through the
  plugin SDK: the chat overlay area (the PIN cover), the session row trailing
  slot (the lock glyph), the status bar, the ⌘K palette and keybinds. It does
  not read or restyle the app's DOM.
- Lock/PIN state is persisted with the SDK's plugin-scoped storage
  (`ctx.storage`, keys under `hermes.plugin.chat-guard.`).
- The PIN is never stored in readable form: only a salted SHA-256 hash of
  it is kept in plugin storage.
- There is no Python backend, dashboard, or HTTP API.

## Disclosure

- **The PIN only covers the chat on screen. It does not protect the saved
  history.** Chat contents remain plaintext in Hermes' session store,
  readable by anyone who can read those files. The lock is a UI cover, not
  encryption. There is no vault feature.
- **Network:** none. No third-party services, no telemetry.
- **Stored data:** lock state and a salted hash of the PIN, in the SDK's
  plugin-scoped storage.
- **Dependencies:** none.
- **Unattended runs:** nothing waits on a person at startup; the PIN prompt
  appears only in the UI when an unlocked chat is opened.

## Requirements

Hermes with the Desktop plugin SDK (chat overlay area and `SESSION_ROW_AREAS`
row decoration slots). Designed against current Hermes (v1.0.x) and the
current desktop app.
