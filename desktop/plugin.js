/**
 * Chat Guard — lock and vault personal chats in the Hermes desktop app.
 *
 * How it works (the intended flow):
 *   1. Set a PIN once:  🔒 chip → "Set PIN"   (or type one on a locked
 *      chat's cover — the first lock offers to set it for you).
 *   2. Lock chats:      ⌘K → "Lock current chat"  (or the mod+shift+L
 *      keybind). Locked chats show an opaque cover over the transcript and
 *      a lock glyph in their sidebar row. "Unlocked" only lasts until the
 *      app restarts — every restart re-locks.
 *   3. Manage:          unlocking, "Unlock all" and changing the PIN all
 *      require verifying the PIN in the 🔒 menu for the current window
 *      session. There is no bypass via ⌘K.
 *   4. Vault (optional): ⌘K → "Vault current chat" encrypts the chat's
 *      history (AES-256-GCM, key = scrypt of the PIN) via the Python
 *      backend and scrubs the plaintext rows from the session store.
 *      "Unvault" restores it.
 *
 * Surfaces: this plugin touches the app only through the plugin SDK —
 *   the chat overlay area (the PIN cover), the session row trailing slot
 *   (the lock glyph), the ⌘K palette, keybinds and the status bar. It does
 *   not read or restyle the app's DOM.
 *
 * Persistence: state (pin, lockedRuntime[], lockedStored[]) is written to
 *   ctx.storage, the SDK's plugin-scoped persistence (keys live under
 *   `hermes.plugin.chat-guard.`). An in-memory mirror is the authoritative
 *   state for the window session; every change updates the mirror first.
 *
 * Module state (unlockedNow, menuUnlocked) resets on every plugin load —
 * intentional: restart = re-lock + re-verify.
 *
 * NOTE: a desktop plugin is not sandboxed — it runs with the app's authority.
 * The PIN is a shoulder-surfing lock, not encryption: storage on disk is
 * readable by the same Windows user. The Vault is the only real encryption.
 */
import {
  CHAT_OVERLAY_AREA,
  SESSION_ROW_AREAS,
  PALETTE_AREA,
  KEYBINDS_AREA,
  Button,
  haptic,
  host,
  useChatOverlay,
} from '@hermes/plugin-sdk'
import { useEffect, useRef, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

let ctxRef = null

/* ---------- tiny reactive bus so every UI piece refreshes on any change ---- */
let version = 0
const subs = new Set()
function bump() {
  version += 1
  for (const fn of [...subs]) fn()
}
function subscribe(fn) {
  subs.add(fn)
  return () => subs.delete(fn)
}
function useGuardVersion() {
  const [, force] = useState(0)
  useEffect(() => subscribe(() => force((v) => v + 1)), [])
}

/* ---------- storage helpers ------------------------------------------------
 * ctx.storage is the SDK's plugin-scoped persistence. The in-memory mirror
 * is the authoritative state for the window session: every change updates
 * the mirror first, then ctx.storage. */
const store = () => ctxRef.storage
const PERSIST_KEYS = ['pin', 'lockedRuntime', 'lockedStored']

const mem = { pin: null, lockedRuntime: [], lockedStored: [] }
let memReady = false

const getPin = () => (memReady ? mem.pin : store().get('pin', null))
const getLockedRuntime = () => (memReady ? mem.lockedRuntime : store().get('lockedRuntime', []))
const getLockedStored = () => (memReady ? mem.lockedStored : store().get('lockedStored', []))

function initMemFromStorage() {
  mem.pin = store().get('pin', null)
  mem.lockedRuntime = store().get('lockedRuntime', [])
  mem.lockedStored = store().get('lockedStored', [])
  memReady = true
}

function saveKey(key, value) {
  mem[key] = value
  try {
    store().set(key, value)
  } catch {
    /* storage may drop writes; the mirror keeps the session consistent */
  }
  bump()
}

/* Unlocked-in-this-window set: module scope, so it resets on every load. */
const unlockedNow = new Set()

/* Management actions (unlock all / change PIN) need a verified PIN in this
 * window session once a PIN exists. Module scope: every load. */
let menuUnlocked = false
const pinRequired = () => !!getPin() && !menuUnlocked

/* ---------- vault (Python backend via ctx.rest) ---------------------------- */
let vaultIndex = {} // {storedSessionId: {messages, bytes, vaultedAt}}
let menuOpenSignal = 0 // palette can ask the chip to open its menu

const hasBackend = () => typeof ctxRef?.rest === 'function'

async function api(path, { method = 'GET', body, timeoutMs = 30000 } = {}) {
  if (!hasBackend()) {
    throw new Error('Chat Guard backend unavailable — enable the chat-guard plugin')
  }
  return ctxRef.rest(path, { method, body, timeoutMs })
}

async function refreshVaultIndex() {
  if (!hasBackend()) return
  try {
    const st = await api('/status')
    vaultIndex = st?.vaults ?? {}
  } catch {
    /* backend restarting, disabled, or gateway unreachable */
  }
}

/* ---------- lock / unlock -------------------------------------------------- */
function lockCurrent() {
  const sid = host.state.focusedSessionId.get()
  const stored = host.state.focusedStoredSessionId.get()
  if (!sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to lock.' })
    return
  }
  const locked = new Set(getLockedRuntime())
  const lockedStored = new Set(getLockedStored())
  locked.add(sid)
  if (stored) lockedStored.add(stored)
  saveKey('lockedRuntime', [...locked])
  saveKey('lockedStored', [...lockedStored])
  unlockedNow.delete(sid) // re-locking must require the PIN again
  if (stored) unlockedNow.delete(stored)
  haptic('tap')
  host.notify({
    kind: 'info',
    message: getPin()
      ? 'Chat Guard: chat locked — it re-locks on every restart.'
      : 'Chat Guard: chat locked — open it to choose a PIN.',
  })
}

function unlockCurrent() {
  const sid = host.state.focusedSessionId.get()
  const stored = host.state.focusedStoredSessionId.get()
  if (!sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to unlock.' })
    return
  }
  if (getLockedRuntime().includes(sid) && pinRequired()) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: enter your PIN on the chat cover to unlock it.',
    })
    return
  }
  saveKey('lockedRuntime', getLockedRuntime().filter((id) => id !== sid))
  saveKey('lockedStored', getLockedStored().filter((id) => id !== stored))
  unlockedNow.add(sid)
  if (stored) unlockedNow.add(stored)
  haptic('tap')
  host.notify({
    kind: 'info',
    message: 'Chat Guard: chat unlocked for this session — it re-locks on restart.',
  })
}

function unlockAll() {
  if (pinRequired()) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: verify your PIN in the 🔒 menu first.',
    })
    return
  }
  saveKey('lockedRuntime', [])
  saveKey('lockedStored', [])
  unlockedNow.clear()
  host.notify({ kind: 'info', message: 'Chat Guard: all chats unlocked for this session.' })
}

function toggleLockCurrent() {
  const sid = host.state.focusedSessionId.get()
  if (!sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat.' })
    return
  }
  // Cover-unlock leaves the chat in lockedRuntime but adds it to unlockedNow;
  // without the unlockedNow check the toggle dead-ends on "enter your PIN on
  // the cover" for a chat whose cover is already dismissed.
  if (getLockedRuntime().includes(sid) && !unlockedNow.has(sid)) unlockCurrent()
  else lockCurrent()
}

/* ---------- vault actions -------------------------------------------------- */
async function vaultStored(stored) {
  if (stored in vaultIndex) {
    host.notify({ kind: 'info', message: 'Chat Guard: this chat is already vaulted.' })
    return
  }
  const pin = getPin()
  if (!pin) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: set a PIN first (🔒 menu) — the vault uses it as its password.',
    })
    return
  }
  if (host.state.busy.get()) {
    host.notify({ kind: 'info', message: 'Chat Guard: wait for the current reply to finish.' })
    return
  }
  try {
    const res = await api('/vault', { method: 'POST', body: { sessionId: stored, password: pin } })
    await refreshVaultIndex()
    haptic('tap')
    host.notify({
      kind: 'info',
      message: `Chat Guard: vaulted — ${res.messages} messages encrypted, plaintext scrubbed.`,
    })
  } catch (e) {
    host.notify({ kind: 'error', message: `Chat Guard: vault failed — ${e?.message ?? e}` })
  }
}

async function vaultCurrent() {
  const stored = host.state.focusedStoredSessionId.get()
  const sid = host.state.focusedSessionId.get()
  if (!stored || !sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to vault.' })
    return
  }
  await vaultStored(stored)
}

async function unvaultStored(stored) {
  if (!(stored in vaultIndex)) {
    host.notify({ kind: 'info', message: 'Chat Guard: this chat is not vaulted.' })
    return
  }
  const pin = getPin()
  if (!pin) {
    host.notify({ kind: 'info', message: 'Chat Guard: no PIN set — cannot unvault.' })
    return
  }
  if (!menuUnlocked) {
    menuOpenSignal += 1
    bump()
    host.notify({
      kind: 'info',
      message: 'Chat Guard: verify your PIN in the 🔒 menu, then unvault again.',
    })
    return
  }
  try {
    const res = await api('/unvault', { method: 'POST', body: { sessionId: stored, password: pin } })
    await refreshVaultIndex()
    haptic('tap')
    host.notify({
      kind: 'info',
      message: `Chat Guard: vault restored — ${res.messages} messages back.`,
    })
  } catch (e) {
    host.notify({ kind: 'error', message: `Chat Guard: unvault failed — ${e?.message ?? e}` })
  }
}

async function unvaultCurrent() {
  const stored = host.state.focusedStoredSessionId.get()
  if (!stored) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to unvault.' })
    return
  }
  await unvaultStored(stored)
}

/* ---------- UI: lock cover over the chat ---------------------------------- */
function LockCover() {
  useGuardVersion()
  const chat = useChatOverlay(0) || {}
  const [pin, setPin] = useState('')
  const [error, setError] = useState('')

  if (!chat.sessionId) return null
  const storedNow = host.state.focusedStoredSessionId.get()
  const lockedByStored = !!storedNow && getLockedStored().includes(storedNow)
  if (!getLockedRuntime().includes(chat.sessionId) && !lockedByStored) return null
  if (unlockedNow.has(chat.sessionId) || (storedNow && unlockedNow.has(storedNow))) return null

  const hasPin = !!getPin()
  const submit = () => {
    const entered = pin.trim()
    if (!entered) return
    const stored = storedNow
    if (!hasPin) {
      if (entered.length < 4) {
        setError('PIN must be at least 4 characters.')
        return
      }
      saveKey('pin', entered)
      unlockedNow.add(chat.sessionId)
      if (stored) unlockedNow.add(stored)
      host.notify({ kind: 'info', message: 'Chat Guard: PIN set — chat unlocked for this session.' })
      return
    }
    if (entered === getPin()) {
      unlockedNow.add(chat.sessionId)
      if (stored) unlockedNow.add(stored)
      setError('')
    } else {
      setError('Wrong PIN.')
      setPin('')
    }
  }

  const surface = 'var(--background, var(--card, var(--ui-sidebar-surface-background)))'
  return jsxs('div', {
    style: {
      position: 'absolute',
      inset: 0,
      background: surface,
      pointerEvents: 'auto', // the layer is click-through by default; opt in
      display: 'flex',
      flexDirection: 'column',
      alignItems: 'center',
      justifyContent: 'center',
      gap: '10px',
      zIndex: 40,
    },
    children: [
      jsx('div', { style: { fontSize: '22px', opacity: 0.75 }, children: '🔒' }),
      jsx('div', {
        style: { fontSize: '13px', color: 'var(--ui-text-secondary, inherit)', maxWidth: '320px', textAlign: 'center' },
        children: hasPin
          ? 'This chat is locked — enter your PIN'
          : 'This chat is locked — choose a PIN (at least 4 characters)',
      }),
      jsx('input', {
        type: 'password',
        value: pin,
        autoFocus: true,
        placeholder: 'PIN',
        onChange: (e) => {
          setPin(e.target.value)
          setError('')
        },
        onKeyDown: (e) => {
          if (e.key === 'Enter') submit()
        },
        style: {
          width: '220px',
          padding: '6px 10px',
          borderRadius: '6px',
          border: '1px solid var(--ui-stroke-secondary, #888)',
          background: 'transparent',
          color: 'inherit',
          fontSize: '13px',
          outline: 'none',
        },
      }),
      jsx(Button, { onClick: submit, children: hasPin ? 'Unlock' : 'Set PIN' }),
      error
        ? jsx('div', { style: { fontSize: '12px', color: 'var(--destructive, #e57373)' }, children: error })
        : null,
    ],
  })
}

/* ---------- UI: lock glyph on session rows -------------------------------- */
function LockGlyph({ sessionId }) {
  useGuardVersion()
  if (!getLockedStored().includes(sessionId)) return null
  return jsx('span', {
    'aria-hidden': true,
    title: 'Locked by Chat Guard',
    style: { fontSize: '11px', lineHeight: 1, opacity: 0.75, marginLeft: '4px' },
    children: '🔒',
  })
}

/* ---------- UI: status-bar chip with PIN management ----------------------- */
function makeAnchor(rect) {
  // Viewport coords for the fixed-position menu (escapes status-bar clipping).
  return {
    bottom: Math.max(8, window.innerHeight - rect.top + 6),
    right: Math.max(8, window.innerWidth - rect.right),
  }
}

const labelStyle = { color: 'var(--ui-text-secondary, inherit)' }
const rowStyle = { display: 'flex', gap: '6px', alignItems: 'center' }

function GuardMenu({ onClose, anchor }) {
  useGuardVersion()
  const [pin, setPin] = useState('')
  const [verify, setVerify] = useState('')
  const [verifyError, setVerifyError] = useState('')
  const ref = useRef(null)
  useEffect(() => {
    const onDoc = (e) => {
      if (ref.current && !ref.current.contains(e.target)) onClose()
    }
    return ctxRef.addEventListener(document, 'mousedown', onDoc)
  }, [])
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    return ctxRef.addEventListener(document, 'keydown', onKey)
  }, [])

  const hasPin = !!getPin()
  const verified = menuUnlocked
  const lockedN = getLockedRuntime().length
  const vaultIds = Object.keys(vaultIndex)
  const surface = 'var(--background, var(--card, var(--ui-sidebar-surface-background)))'
  const inputStyle = {
    flex: 1,
    minWidth: 0,
    padding: '4px 8px',
    borderRadius: '6px',
    border: '1px solid var(--ui-stroke-secondary, #888)',
    background: 'transparent',
    color: 'inherit',
    fontSize: '12px',
  }

  const submitVerify = () => {
    const entered = verify.trim()
    if (!entered) return
    if (!hasPin || entered === getPin()) {
      menuUnlocked = true
      setVerify('')
      setVerifyError('')
      host.notify({ kind: 'info', message: 'Chat Guard: verified for this session.' })
    } else {
      setVerifyError('Wrong PIN.')
      setVerify('')
    }
  }

  const submitPin = () => {
    const p = pin.trim()
    if (p.length < 4) {
      host.notify({ kind: 'error', message: 'PIN must be at least 4 characters.' })
      return
    }
    if (hasPin && !verified) {
      // Changing the PIN is a management action: verify first (otherwise
      // anyone at the keyboard could set a new PIN and unlock everything).
      host.notify({ kind: 'info', message: 'Chat Guard: verify your current PIN first.' })
      return
    }
    saveKey('pin', p)
    setPin('')
    host.notify({
      kind: 'info',
      message: hasPin ? 'Chat Guard: PIN changed.' : 'Chat Guard: PIN set. Now lock a chat (⌘K → Lock current chat).',
    })
  }

  return jsxs('div', {
    ref,
    style: {
      // Fixed + viewport coords: escapes overflow clipping on status-bar
      // ancestors (an absolutely-positioned menu gets cut in half there).
      position: 'fixed',
      bottom: anchor?.bottom ?? 32,
      right: anchor?.right ?? 8,
      zIndex: 9999,
      width: '270px',
      maxHeight: '70vh',
      overflowY: 'auto',
      padding: '10px',
      borderRadius: '8px',
      border: '1px solid var(--ui-stroke-secondary, #888)',
      background: surface,
      boxShadow: '0 4px 16px rgba(0,0,0,0.25)',
      display: 'flex',
      flexDirection: 'column',
      gap: '8px',
      fontSize: '12px',
    },
    children: [
      jsx('div', { style: { fontWeight: 600 }, children: 'Chat Guard' }),

      /* ---- status block ---- */
      jsxs('div', {
        style: { display: 'flex', flexDirection: 'column', gap: '2px', fontSize: '11px', ...labelStyle },
        children: [
          jsx('div', { children: hasPin ? 'PIN: set' : 'PIN: not set' }),
          jsx('div', {
            children: [`${lockedN} locked · ${vaultIds.length} vaulted`],
          }),
        ],
      }),

      /* ---- no PIN yet: set one ---- */
      !hasPin
        ? jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: '4px' }, children: [
            jsx('div', { style: labelStyle, children: 'Set a PIN — required to protect locked chats.' }),
            jsxs('div', { style: rowStyle, children: [
              jsx('input', {
                type: 'password',
                value: pin,
                placeholder: 'PIN (min 4 chars)',
                autoFocus: true,
                onChange: (e) => setPin(e.target.value),
                onKeyDown: (e) => {
                  if (e.key === 'Enter') submitPin()
                },
                style: inputStyle,
              }),
              jsx(Button, { onClick: submitPin, children: 'Save PIN' }),
            ] }),
          ] })
        : null,

      /* ---- PIN set, not verified: verify to manage ---- */
      hasPin && !verified
        ? jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: '4px' }, children: [
            jsx('div', { style: labelStyle, children: 'Enter your PIN to manage locks.' }),
            jsxs('div', { style: rowStyle, children: [
              jsx('input', {
                type: 'password',
                value: verify,
                placeholder: 'PIN',
                autoFocus: true,
                onChange: (e) => {
                  setVerify(e.target.value)
                  setVerifyError('')
                },
                onKeyDown: (e) => {
                  if (e.key === 'Enter') submitVerify()
                },
                style: inputStyle,
              }),
              jsx(Button, { onClick: submitVerify, children: 'Verify' }),
            ] }),
            verifyError
              ? jsx('div', { style: { fontSize: '11px', color: 'var(--destructive, #e57373)' }, children: verifyError })
              : null,
          ] })
        : null,

      /* ---- verified: management actions ---- */
      hasPin && verified
        ? jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: '6px' }, children: [
            lockedN > 0
              ? jsxs('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' }, children: [
                  jsx('span', { children: `${lockedN} locked (this session)` }),
                  jsx(Button, { onClick: unlockAll, children: 'Unlock all' }),
                ] })
              : null,
            jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: '4px' }, children: [
              jsx('div', { style: labelStyle, children: 'Change PIN' }),
              jsxs('div', { style: rowStyle, children: [
                jsx('input', {
                  type: 'password',
                  value: pin,
                  placeholder: 'New PIN (min 4 chars)',
                  onChange: (e) => setPin(e.target.value),
                  onKeyDown: (e) => {
                    if (e.key === 'Enter') submitPin()
                  },
                  style: inputStyle,
                }),
                jsx(Button, { onClick: submitPin, children: 'Save' }),
              ] }),
            ] }),
          ] })
        : null,

      /* ---- vault list (informational) ---- */
      vaultIds.length
        ? jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: '4px' }, children: [
            jsx('div', { style: { ...labelStyle }, children: `${vaultIds.length} vaulted (encrypted at rest)` }),
            ...vaultIds.map((id) =>
              jsx('div', {
                key: id,
                style: { fontSize: '11px', wordBreak: 'break-all' },
                children: `🔐 ${id.slice(0, 18)}… · ${vaultIndex[id]?.messages ?? '?'} msgs`,
              }),
            ),
            jsx('div', { style: { fontSize: '11px', ...labelStyle }, children: 'Focus a vaulted chat and run “Unvault current chat”.' }),
          ] })
        : null,
    ],
  })
}

function GuardChip() {
  useGuardVersion()
  const [open, setOpen] = useState(false)
  const [anchor, setAnchor] = useState(null)
  const btnRef = useRef(null)
  const lockedN = getLockedRuntime().length
  const vaultedN = Object.keys(vaultIndex).length
  const seenSignal = useRef(menuOpenSignal)
  // A palette command can ask the menu to open (e.g. to verify before unvault).
  useEffect(() => {
    if (seenSignal.current !== menuOpenSignal) {
      seenSignal.current = menuOpenSignal
      setOpen(true)
      const r = btnRef.current?.getBoundingClientRect()
      if (r) setAnchor(makeAnchor(r))
    }
  })
  const total = lockedN + vaultedN
  return jsxs('div', {
    style: { position: 'relative', display: 'flex', alignItems: 'center' },
    children: [
      jsx('button', {
        ref: btnRef,
        onClick: () => {
          if (!open) {
            const r = btnRef.current?.getBoundingClientRect()
            if (r) setAnchor(makeAnchor(r))
          }
          setOpen((o) => !o)
          refreshVaultIndex().then(bump)
          haptic('tap')
        },
        title: 'Chat Guard',
        style: {
          fontSize: '11px',
          padding: '2px 6px',
          borderRadius: '6px',
          border: '1px solid var(--ui-stroke-secondary, transparent)',
          background: 'transparent',
          color: 'var(--ui-text-secondary, inherit)',
          cursor: 'pointer',
        },
        children: total > 0 ? `🔒 ${total}` : '🔒',
      }),
      open ? jsx(GuardMenu, { onClose: () => setOpen(false), anchor }) : null,
    ],
  })
}

/* ---------- plugin registration ------------------------------------------- */
export default {
  id: 'chat-guard',
  name: 'Chat Guard',

  register(ctx) {
    ctxRef = ctx
    if (!memReady) initMemFromStorage()

    ctx.register({
      id: 'lock-cover',
      area: CHAT_OVERLAY_AREA,
      render: LockCover,
    })

    ctx.register({
      id: 'lock-glyph',
      area: SESSION_ROW_AREAS.trailing,
      data: { render: ({ sessionId }) => jsx(LockGlyph, { sessionId }) },
    })

    ctx.registerMany([
      {
        id: 'lock',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.lock', label: 'Lock current chat', keywords: ['chat', 'guard', 'lock', 'private'], run: lockCurrent },
      },
      {
        id: 'unlock',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.unlock', label: 'Unlock current chat', keywords: ['chat', 'guard', 'unlock'], run: unlockCurrent },
      },
      {
        id: 'vault',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.vault', label: 'Vault current chat (encrypt & scrub)', keywords: ['chat', 'guard', 'vault', 'encrypt', 'secret'], run: vaultCurrent },
      },
      {
        id: 'unvault',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.unvault', label: 'Unvault current chat', keywords: ['chat', 'guard', 'unvault', 'decrypt', 'restore'], run: unvaultCurrent },
      },
      {
        id: 'self-test',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.selftest',
          label: 'Chat Guard: run self-test (diagnostics)',
          keywords: ['chat', 'guard', 'selftest', 'debug', 'diagnostics'],
          run: () => {
            host.notify({
              kind: 'info',
              message: `Chat Guard self-test: backend ${hasBackend() ? 'online' : 'OFFLINE'}, ${Object.keys(vaultIndex).length} vault(s) indexed, storage ${memReady ? 'ready' : 'NOT initialized'}.`,
            })
          },
        },
      },
      {
        id: 'toggle-lock',
        area: KEYBINDS_AREA,
        data: {
          id: 'chat-guard.toggle',
          label: 'Lock / unlock current chat',
          category: 'Chat Guard',
          defaults: ['mod+shift+l'],
          run: toggleLockCurrent,
        },
      },
    ])

    ctx.register({
      id: 'chip',
      area: 'statusBar.right',
      order: 130,
      render: () => jsx(GuardChip, {}),
    })

    // Reset module state on unload/reload/disable so a later load starts
    // clean (restart = re-lock + re-verify).
    if (typeof ctx.onDispose === 'function') {
      ctx.onDispose(() => {
        memReady = false
        mem.pin = null
        mem.lockedRuntime = []
        mem.lockedStored = []
        unlockedNow.clear()
        menuUnlocked = false
        vaultIndex = {}
      })
    }

    // Warm the vault index in the background.
    refreshVaultIndex().then(bump).catch(() => {})
  },
}