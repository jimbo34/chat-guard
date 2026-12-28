/**
 * Chat Guard — PIN-lock personal chats in the Hermes desktop app.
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
 *
 * Surfaces: this plugin touches the app only through the plugin SDK —
 *   the chat overlay area (the PIN cover), the session row trailing slot
 *   (the lock glyph), the ⌘K palette, keybinds and the status bar. It does
 *   not read or restyle the app's DOM.
 *
 * Persistence: state (pinHash, lockedRuntime[], lockedStored[], sessionMap) is written
 *   to ctx.storage, the SDK's plugin-scoped persistence (keys live under
 *   `hermes.plugin.chat-guard.`). The PIN itself is never stored — only a
 *   salted SHA-256 hash of it. An in-memory mirror is the authoritative
 *   state for the window session; every change updates the mirror first.
 *
 * Module state (unlockedNow, menuUnlocked) resets on every plugin load —
 * intentional: restart = re-lock + re-verify.
 *
 * NOTE: the PIN only covers the chat on screen. It does NOT protect the
 * saved history: chat contents remain plaintext in Hermes' session store,
 * readable by anyone who can read those files. This is a UI lock, not
 * encryption. There is no vault — see README for the disclosure.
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
const PERSIST_KEYS = ['pinHash', 'lockedRuntime', 'lockedStored', 'sessionMap']

const mem = { pinHash: null, lockedRuntime: [], lockedStored: [], sessionMap: {} }
let memReady = false
/* Plaintext PIN left by pre-hash versions, held in memory only until it
 * can be re-stored as a hash. Never written back to storage. */
let legacyPin = null

const getPinHash = () => (memReady ? mem.pinHash : store().get('pinHash', null))
const hasPin = () => !!getPinHash() || !!legacyPin
const getLockedRuntime = () => (memReady ? mem.lockedRuntime : store().get('lockedRuntime', []))
const getLockedStored = () => (memReady ? mem.lockedStored : store().get('lockedStored', []))

function initMemFromStorage() {
  mem.pinHash = store().get('pinHash', null)
  mem.lockedRuntime = store().get('lockedRuntime', [])
  mem.lockedStored = store().get('lockedStored', [])
  mem.sessionMap = store().get('sessionMap', {}) || {}
  memReady = true
  // Migrate a plaintext PIN stored by older versions: keep it in memory
  // only, and re-store it as a salted hash (see migrateLegacyPin).
  const old = store().get('pin', null)
  if (typeof old === 'string' && old && !isPinHashRecord(mem.pinHash)) {
    legacyPin = old
  }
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

/* ---------- PIN hashing ----------------------------------------------------
 * Only a salted SHA-256 hash of the PIN is ever persisted, under the
 * `pinHash` key: { v: 1, salt, hash } (hex). Verification recomputes the
 * hash with the stored salt. crypto.subtle is async, so set/verify are
 * async too. If Web Crypto is unavailable, refuse rather than fall back
 * to storing the PIN in readable form. */
const bytesToHex = (bytes) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('')
const hexToBytes = (hex) => {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}
const isPinHashRecord = (r) =>
  !!r && typeof r === 'object' && r.v === 1 &&
  typeof r.salt === 'string' && typeof r.hash === 'string' &&
  /^[0-9a-f]+$/.test(r.salt) && /^[0-9a-f]{64}$/.test(r.hash)

async function hashPin(pin, saltHex) {
  const subtle = globalThis.crypto?.subtle
  if (!subtle) throw new Error('Web Crypto unavailable — PIN not stored')
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16))
  const pinBytes = new TextEncoder().encode(pin)
  const data = new Uint8Array(salt.length + pinBytes.length)
  data.set(salt, 0)
  data.set(pinBytes, salt.length)
  const digest = await subtle.digest('SHA-256', data)
  return { v: 1, salt: bytesToHex(salt), hash: bytesToHex(digest) }
}

async function setPinHash(pin) {
  const record = await hashPin(pin)
  legacyPin = null
  saveKey('pinHash', record)
}

async function verifyPin(entered) {
  const record = getPinHash()
  if (isPinHashRecord(record)) {
    try {
      const candidate = await hashPin(entered, record.salt)
      // Compare digests without short-circuiting on the first difference.
      let diff = 0
      for (let i = 0; i < record.hash.length; i++) diff |= record.hash.charCodeAt(i) ^ candidate.hash.charCodeAt(i)
      return diff === 0
    } catch {
      return false
    }
  }
  // Legacy plaintext still in memory (migration pending): accept it, then
  // replace it with a hash so it is not kept readable.
  if (legacyPin && entered === legacyPin) {
    migrateLegacyPin()
    return true
  }
  return false
}

async function migrateLegacyPin() {
  if (!legacyPin) return
  const pin = legacyPin
  legacyPin = null
  try {
    const record = await hashPin(pin)
    saveKey('pinHash', record)
  } catch {
    /* leave the in-memory copy; the next successful verify retries */
    legacyPin = pin
    return
  }
  try {
    store().remove('pin')
  } catch {
    /* the hash is authoritative; a stale readable copy is best-effort */
  }
}

/* Unlocked-in-this-window set: module scope, so it resets on every load. */
const unlockedNow = new Set()

/* Management actions (unlock all / change PIN) need a verified PIN in this
 * window session once a PIN exists. Module scope: every load. */
let menuUnlocked = false
const pinRequired = () => hasPin() && !menuUnlocked

/* A chat counts as locked if either id form says so. Runtime ids can
 * change across restart while the stored (durable) lock persists, so
 * checking only lockedRuntime lets a saved lock be unlocked PIN-free
 * after restart. */
const isLocked = (sid, stored) =>
  (sid && getLockedRuntime().includes(sid)) ||
  (!!stored && getLockedStored().includes(stored))

/* runtime id -> durable (stored) id, recorded whenever the focused
 * session is known. Lets each pane decide from its OWN sessionId,
 * instead of the globally focused chat — a locked pane beside a
 * focused unlocked chat must stay covered. */
const storedForRuntime = (sid) => (sid && mem.sessionMap[sid]) || null
function recordSessionMap(sid, stored) {
  if (!sid || !stored || mem.sessionMap[sid] === stored) return
  saveKey('sessionMap', { ...mem.sessionMap, [sid]: stored })
}

/* ---------- lock / unlock -------------------------------------------------- */
function lockCurrent() {
  const sid = host.state.focusedSessionId.get()
  const stored = host.state.focusedStoredSessionId.get()
  if (!sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to lock.' })
    return
  }
  recordSessionMap(sid, stored)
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
    message: hasPin()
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
  recordSessionMap(sid, stored)
  if (isLocked(sid, stored) && pinRequired()) {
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
  // the cover" for a chat whose cover is already dismissed. A saved
  // (stored) lock counts too: after restart the runtime id may be new.
  const stored = host.state.focusedStoredSessionId.get()
  const locked = isLocked(sid, stored)
  const sessionUnlocked = unlockedNow.has(sid) || (!!stored && unlockedNow.has(stored))
  if (locked && !sessionUnlocked) unlockCurrent()
  else lockCurrent()
}

/* ---------- UI: lock cover over the chat ---------------------------------- */
function LockCover() {
  useGuardVersion()
  const chat = useChatOverlay(0) || {}
  const [pin, setPin] = useState('')
  const [error, setError] = useState('')
  const submitting = useRef(false)

  if (!chat.sessionId) return null
  // Decide from THIS pane's own session, not the globally focused chat:
  // when focus moves to an unlocked chat beside a locked pane, the
  // focused stored id is the unlocked chat's and a focused-only check
  // would uncover the locked pane. The durable id comes from the
  // persisted runtime->stored map; the focused atoms are only used
  // when this pane IS the focused one.
  let storedNow = storedForRuntime(chat.sessionId)
  if (!storedNow && host.state.focusedSessionId.get() === chat.sessionId) {
    storedNow = host.state.focusedStoredSessionId.get()
    recordSessionMap(chat.sessionId, storedNow)
  }
  if (!isLocked(chat.sessionId, storedNow)) return null
  if (unlockedNow.has(chat.sessionId) || (storedNow && unlockedNow.has(storedNow))) return null

  const pinSet = hasPin()
  const submit = async () => {
    const entered = pin.trim()
    if (!entered || submitting.current) return
    submitting.current = true
    try {
      const stored = storedNow
      if (!pinSet) {
        if (entered.length < 4) {
          setError('PIN must be at least 4 characters.')
          return
        }
        try {
          await setPinHash(entered)
        } catch {
          setError('Could not store the PIN — try again.')
          return
        }
        unlockedNow.add(chat.sessionId)
        if (stored) unlockedNow.add(stored)
        host.notify({ kind: 'info', message: 'Chat Guard: PIN set — chat unlocked for this session.' })
        return
      }
      if (await verifyPin(entered)) {
        unlockedNow.add(chat.sessionId)
        if (stored) unlockedNow.add(stored)
        setError('')
      } else {
        setError('Wrong PIN.')
        setPin('')
      }
    } finally {
      submitting.current = false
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
        children: pinSet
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
      jsx(Button, { onClick: submit, children: pinSet ? 'Unlock' : 'Set PIN' }),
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

  const pinSet = hasPin()
  const verified = menuUnlocked
  const lockedN = getLockedRuntime().length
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

  const submitVerify = async () => {
    const entered = verify.trim()
    if (!entered) return
    if (!pinSet || (await verifyPin(entered))) {
      menuUnlocked = true
      setVerify('')
      setVerifyError('')
      host.notify({ kind: 'info', message: 'Chat Guard: verified for this session.' })
    } else {
      setVerifyError('Wrong PIN.')
      setVerify('')
    }
  }

  const submitPin = async () => {
    const p = pin.trim()
    if (p.length < 4) {
      host.notify({ kind: 'error', message: 'PIN must be at least 4 characters.' })
      return
    }
    if (pinSet && !verified) {
      // Changing the PIN is a management action: verify first (otherwise
      // anyone at the keyboard could set a new PIN and unlock everything).
      host.notify({ kind: 'info', message: 'Chat Guard: verify your current PIN first.' })
      return
    }
    try {
      await setPinHash(p)
    } catch {
      host.notify({ kind: 'error', message: 'Chat Guard: could not store the PIN — try again.' })
      return
    }
    setPin('')
    host.notify({
      kind: 'info',
      message: pinSet ? 'Chat Guard: PIN changed.' : 'Chat Guard: PIN set. Now lock a chat (⌘K → Lock current chat).',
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
          jsx('div', { children: pinSet ? 'PIN: set' : 'PIN: not set' }),
          jsx('div', {
            children: [`${lockedN} locked`],
          }),
        ],
      }),

      /* ---- no PIN yet: set one ---- */
      !pinSet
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
      pinSet && !verified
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
      pinSet && verified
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
    ],
  })
}

function GuardChip() {
  useGuardVersion()
  const [open, setOpen] = useState(false)
  const [anchor, setAnchor] = useState(null)
  const btnRef = useRef(null)
  const lockedN = getLockedRuntime().length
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
        children: lockedN > 0 ? `🔒 ${lockedN}` : '🔒',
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
        id: 'self-test',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.selftest',
          label: 'Chat Guard: run self-test (diagnostics)',
          keywords: ['chat', 'guard', 'selftest', 'debug', 'diagnostics'],
          run: () => {
            host.notify({
              kind: 'info',
              message: `Chat Guard self-test: ${getLockedRuntime().length} locked chat(s), storage ${memReady ? 'ready' : 'NOT initialized'}.`,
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
        mem.pinHash = null
        mem.lockedRuntime = []
        mem.lockedStored = []
        mem.sessionMap = {}
        legacyPin = null
        unlockedNow.clear()
        menuUnlocked = false
      })
    }

    // Migrate a plaintext PIN left by older versions to a salted hash.
    if (legacyPin) migrateLegacyPin().catch(() => {})
  },
}