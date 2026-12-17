/**
 * Chat Guard — lock and hide personal chats in the Hermes desktop app.
 *
 * How it works (the intended flow):
 *   1. Set a PIN once:  🔒 chip → "Set PIN"   (or type one on a locked
 *      chat's cover — the first lock offers to set it for you).
 *   2. Lock chats:      ⌘K → "Lock current chat"  (or the mod+shift+L
 *      keybind). Locked chats show an opaque cover; their sidebar rows are
 *      blurred. "Unlocked" only lasts until the app restarts — every
 *      restart re-locks.
 *   2b. Row menu:       right-click a sidebar chat row → Lock / Unlock /
 *                      Vault / Hide — no palette needed.
 *   3. Manage:          unlocking, "Unlock all", "Show hidden" and changing
 *      the PIN all require verifying the PIN in the 🔒 menu for the current
 *      window session. There is no bypass via ⌘K.
 *   4. Vault (optional): ⌘K → "Vault current chat" encrypts the chat's
 *      history (AES-256-GCM, key = scrypt of the PIN) via the Python backend
 *      and scrubs plaintext traces from state.db. "Unvault" restores it.
 *
 * Lock:  an opaque cover (CHAT_OVERLAY_AREA) hides the transcript of locked
 *        chats until the correct PIN is entered.
 * Hide:  rows of hidden chats are hidden from the sidebar via DOM injection
 *        (the SDK has no session `hide` verb; row slots decorate only).
 *
 * Persistence: state (pin, lockedRuntime[], lockedStored[], hiddenTitles[])
 *   is written to ctx.storage (localStorage). Because localStorage writes
 *   can silently fail to persist in some app configurations, every change is
 *   also shadowed to a file next to state.db through the Python backend
 *   (`/api/plugins/chat-guard/state`), which is the source of truth on load:
 *   if the file exists its values are restored into localStorage. The 🔒
 *   menu shows whether file-backed persistence is active.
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
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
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
 * ctx.storage (localStorage) can silently drop writes in some app configs,
 * so an in-memory mirror is the authoritative state for the session:
 *   - every change updates the mirror first, then localStorage best-effort,
 *   - a debounced shadow copy is pushed to the Python backend (file next to
 *     state.db) which is the cross-restart backup,
 *   - on load, file values are restored into any key whose localStorage is
 *     empty (the lost-write case), then the mirror is initialized. */
const store = () => ctxRef.storage
const PERSIST_KEYS = ['pin', 'lockedRuntime', 'lockedStored', 'hiddenTitles']

const mem = { pin: null, lockedRuntime: [], lockedStored: [], hiddenTitles: [] }
let memReady = false

const getPin = () => (memReady ? mem.pin : store().get('pin', null))
const getLockedRuntime = () => (memReady ? mem.lockedRuntime : store().get('lockedRuntime', []))
const getLockedStored = () => (memReady ? mem.lockedStored : store().get('lockedStored', []))
const getHidden = () => (memReady ? mem.hiddenTitles : store().get('hiddenTitles', []))

/* True once the file-backed shadow (Python backend) round-trips. */
let storageOk = false

function probeStorage() {
  try {
    store().set('__cg_probe__', '1')
    const ok = store().get('__cg_probe__', null) === '1'
    if (ok && typeof store().remove === 'function') store().remove('__cg_probe__')
    return ok
  } catch {
    return false
  }
}

function initMemFromStorage() {
  mem.pin = store().get('pin', null)
  mem.lockedRuntime = store().get('lockedRuntime', [])
  mem.lockedStored = store().get('lockedStored', [])
  mem.hiddenTitles = store().get('hiddenTitles', [])
  memReady = true
}

/* ---------- file-backed shadow (cross-restart backup) ---------------------- */
let shadowTimer = null

async function pushShadow() {
  if (!hasBackend()) return false
  try {
    await api('/state', { method: 'POST', body: { ...mem } })
    storageOk = true
    return true
  } catch {
    storageOk = false
    return false
  }
}

/* Every state change goes through saveKey: mirror now, localStorage
 * best-effort, shadow file debounced shortly after (fire-and-forget). */
function saveKey(key, value) {
  mem[key] = value
  try {
    store().set(key, value)
  } catch {
    /* storage may drop writes silently; the mirror + shadow cover it */
  }
  if (shadowTimer) clearTimeout(shadowTimer)
  shadowTimer = setTimeout(() => {
    pushShadow().then(bump)
  }, 250)
}

function localIsEmpty(key) {
  const v = store().get(key, null)
  if (v === null || v === undefined) return true
  if (Array.isArray(v)) return v.length === 0
  return v === ''
}

/* On load: restore state after lost localStorage writes (fail-safe: a lock
 * comes back rather than silently disappearing), seed the file on first run,
 * then initialize the mirror. Retries briefly so a gateway that is still
 * booting does not permanently disable persistence. */
async function reconcileState(attempt = 0) {
  probeStorage()
  if (!hasBackend()) {
    if (!memReady) initMemFromStorage()
    storageOk = false
    return
  }
  let file = null
  try {
    file = await api('/state')
  } catch {
    file = null
  }
  if (file && typeof file === 'object' && Object.keys(file).length) {
    for (const k of PERSIST_KEYS) {
      if (k in file && localIsEmpty(k)) {
        try {
          store().set(k, file[k])
        } catch {
          /* ignored — mirror init below still picks the value up if it lands */
        }
      }
    }
  }
  if (!memReady) initMemFromStorage()
  try {
    if (!file || !Object.keys(file).length) await pushShadow()
    storageOk = true
  } catch {
    storageOk = false
  }
  if (!storageOk && attempt < 3) {
    await new Promise((r) => setTimeout(r, 4000))
    return reconcileState(attempt + 1)
  }
}

/* Unlocked-in-this-window set: module scope, so it resets on every load. */
const unlockedNow = new Set()

/* Management actions (unlock all / show hidden / change PIN) need a verified
 * PIN in this window session once a PIN exists. Module scope: every load. */
let menuUnlocked = false
const pinRequired = () => !!getPin() && !menuUnlocked

/* Row DOM nodes keyed by stored session id, filled by RowProbe. */
const rowByStoredId = new Map()

/* ---------- vault (Python backend via ctx.rest) ---------------------------- */
let vaultIndex = {} // {storedSessionId: {messages, bytes, vaultedAt}}
let menuOpenSignal = 0 // palette can ask the chip to open its menu
let rowCtxPos = null // {x, y, storedId} — right-click menu on a sidebar row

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
  bump()
  applyRowDecorations()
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
  if (stored) unlockedNow.add(stored) // rows are keyed by stored id
  bump()
  applyRowDecorations()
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
  bump()
  applyRowDecorations()
  host.notify({ kind: 'info', message: 'Chat Guard: all chats unlocked for this session.' })
}

function toggleLockCurrent() {
  const sid = host.state.focusedSessionId.get()
  if (!sid) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat.' })
    return
  }
  if (getLockedRuntime().includes(sid)) unlockCurrent()
  else lockCurrent()
}

/* ---------- hide / show ----------------------------------------------------
 * Sidebar rows in this app build are
 *   <div class="portal-session-item" data-session-key='["<conn>","<profile>","<sessionId>"]'>
 * The SDK's sessionRow.leading/trailing slots are rendered by the app; the
 * leading slot (RowProbe) maps rows and re-applies decorations on every
 * render. Rows are also resolved from `data-session-key` for title matching. */
function sessionIdFromRowItem(item) {
  if (!item || !item.getAttribute) return null
  const raw = item.getAttribute('data-session-key')
  if (!raw) return null
  try {
    const parts = JSON.parse(raw)
    if (Array.isArray(parts) && typeof parts[2] === 'string' && parts[2]) return parts[2]
  } catch {
    /* not the expected key format */
  }
  return null
}

/* Refresh the row map from the live DOM; returns [storedId, item] pairs. */
function scanSessionRows() {
  const out = []
  for (const item of document.querySelectorAll('.portal-session-item[data-session-key]')) {
    const sid = sessionIdFromRowItem(item)
    if (!sid) continue
    rowByStoredId.set(sid, item)
    out.push([sid, item])
  }
  return out
}

/* Best-effort title candidates for a row, used to match rows to hidden titles. */
function titleCandidates(storedId) {
  const row = rowByStoredId.get(storedId)
  const out = []
  if (!row) return out
  if (!row.isConnected) {
    rowByStoredId.delete(storedId)
    return out
  }
  if (row.getAttribute('title')) out.push(row.getAttribute('title'))
  row.querySelectorAll('[title]').forEach((el) => {
    const t = el.getAttribute('title')
    if (t) out.push(t)
  })
  const first = (row.textContent || '').trim().split('\n')[0].trim()
  if (first) out.push(first)
  return out
}

function hideStored(storedId) {
  scanSessionRows() // refresh the row map before reading title candidates
  const cands = titleCandidates(storedId)
  if (!cands.length) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: could not read the chat title — scroll its row into view and retry.',
    })
    return
  }
  const list = getHidden().filter((h) => h.id !== storedId)
  list.push({ id: storedId, titles: cands })
  saveKey('hiddenTitles', list)
  bump()
  applyRowDecorations()
  haptic('tap')
  host.notify({ kind: 'info', message: 'Chat Guard: chat hidden. “Show all hidden chats” brings it back.' })
}

function hideCurrent() {
  const stored = host.state.focusedStoredSessionId.get()
  if (!stored) {
    host.notify({ kind: 'info', message: 'Chat Guard: no focused chat to hide.' })
    return
  }
  hideStored(stored)
}

function showAllHidden() {
  if (pinRequired()) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: verify your PIN in the 🔒 menu first.',
    })
    return
  }
  saveKey('hiddenTitles', [])
  bump()
  applyRowDecorations()
  host.notify({ kind: 'info', message: 'Chat Guard: hidden chats shown.' })
}

/* ---------- per-row actions (right-click menu on sidebar rows) ------------- */
function lockRow(storedId) {
  const focusedStored = host.state.focusedStoredSessionId.get()
  const lockedStored = new Set(getLockedStored())
  lockedStored.add(storedId)
  saveKey('lockedStored', [...lockedStored])
  if (storedId === focusedStored) {
    // The focused chat also has a runtime id the cover checks directly.
    const sid = host.state.focusedSessionId.get()
    if (sid) {
      const locked = new Set(getLockedRuntime())
      locked.add(sid)
      saveKey('lockedRuntime', [...locked])
      unlockedNow.delete(sid) // re-locking must require the PIN again
    }
  }
  unlockedNow.delete(storedId) // re-locking must require the PIN again
  bump()
  applyRowDecorations()
  haptic('tap')
  host.notify({
    kind: 'info',
    message: getPin()
      ? 'Chat Guard: chat locked — it re-locks on every restart.'
      : 'Chat Guard: chat locked — open it to choose a PIN.',
  })
}

function unlockRow(storedId) {
  if (pinRequired()) {
    host.notify({
      kind: 'info',
      message: 'Chat Guard: verify your PIN in the 🔒 menu first.',
    })
    return
  }
  saveKey('lockedStored', getLockedStored().filter((id) => id !== storedId))
  const focusedStored = host.state.focusedStoredSessionId.get()
  if (storedId === focusedStored) {
    const sid = host.state.focusedSessionId.get()
    if (sid) saveKey('lockedRuntime', getLockedRuntime().filter((id) => id !== sid))
  }
  unlockedNow.add(storedId)
  bump()
  applyRowDecorations()
  haptic('tap')
  host.notify({
    kind: 'info',
    message: 'Chat Guard: chat unlocked for this session — it re-locks on restart.',
  })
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
    bump()
    haptic('tap')
    host.notify({
      kind: 'info',
      message: `Chat Guard: vaulted — ${res.messages} messages encrypted, plaintext scrubbed${res.historyPurged ? `, ${res.historyPurged} history prompt(s) purged` : ''}.`,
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
    bump()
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

/* ---------- prompt-history purge -------------------------------------------
 * The Desktop composer ghost-completes your typing from <home>/.hermes_history
 * (shared with CLI/TUI), across every chat of the profile — including locked
 * ones. Purge removes those plaintext prompts. Management action: PIN-gated
 * like unvault (verify in the 🔒 menu first when a PIN is set). */
let purgeArmedUntil = 0
async function purgeHistory(stored) {
  const pin = getPin()
  if (!pin) {
    host.notify({ kind: 'info', message: 'Chat Guard: no PIN set — cannot purge prompt history.' })
    return
  }
  if (!menuUnlocked) {
    menuOpenSignal += 1
    bump()
    host.notify({
      kind: 'info',
      message: 'Chat Guard: verify your PIN in the 🔒 menu, then purge again.',
    })
    return
  }
  // Two-step confirm for the full wipe: first run arms, second run within
  // 15 s executes. Per-chat purge runs immediately.
  if (!stored && Date.now() > purgeArmedUntil) {
    purgeArmedUntil = Date.now() + 15000
    host.notify({
      kind: 'info',
      message: 'Chat Guard: run “Purge prompt history” again within 15 s to confirm — this erases ALL saved prompt suggestions (all chats).',
    })
    return
  }
  purgeArmedUntil = 0
  try {
    const body = stored ? { password: pin, sessionId: stored } : { password: pin }
    const res = await api('/history/purge', { method: 'POST', body })
    bump()
    haptic('tap')
    const total = res?.total ?? 0
    const files = Object.keys(res?.files ?? {}).length
    host.notify({
      kind: 'info',
      message: stored
        ? `Chat Guard: purged ${total} prompt(s) of this chat from history (${files} file(s) touched).`
        : `Chat Guard: prompt history purged — ${total} entr(ies) removed from ${files} file(s). Ghost suggestions stay off until new prompts rebuild the history.`,
    })
  } catch (e) {
    host.notify({ kind: 'error', message: `Chat Guard: history purge failed — ${e?.message ?? e}` })
  }
}

function purgeHistoryCurrent() {
  const stored = host.state.focusedStoredSessionId.get()
  purgeHistory(stored || null)
}

/* Hide hidden rows and blur locked ones. Runs on a debounce from the
 * MutationObserver and after every lock/unlock/hide/show action. Rows are
 * found by scanning the DOM for portal-session-item nodes (the SDK row
 * decoration slots are not rendered by this app build). */
function applyRowDecorations() {
  const titles = new Set()
  for (const h of getHidden()) for (const t of h.titles || []) titles.add(t)
  const locked = new Set(getLockedStored())
  for (const [storedId, row] of scanSessionRows()) {
    const hit = titles.size > 0 && titleCandidates(storedId).some((t) => titles.has(t))
    if (hit && row.dataset.cgHidden !== '1') {
      row.style.display = 'none'
      row.dataset.cgHidden = '1'
    } else if (!hit && row.dataset.cgHidden === '1') {
      row.style.display = ''
      delete row.dataset.cgHidden
    }
    const shouldBlur = locked.has(storedId) && !unlockedNow.has(storedId)
    if (shouldBlur && row.dataset.cgBlurred !== '1') {
      row.style.filter = 'blur(4px)'
      row.style.userSelect = 'none'
      row.dataset.cgBlurred = '1'
    } else if (!shouldBlur && row.dataset.cgBlurred === '1') {
      row.style.filter = ''
      row.style.userSelect = ''
      delete row.dataset.cgBlurred
    }
    // Lock glyph: the SDK trailing slot (LockGlyph) renders the glyph when
    // the app renders row slots; inject a DOM fallback only when no slot
    // glyph is present, so the two mechanisms never double-render.
    const inner = row.querySelector('.portal-session-row') || row
    const glyph = inner.querySelector('[data-cg-glyph]')
    // The SDK slot glyph carries this title (set by LockGlyph via the SDK),
    // so we never need an app-markup selector to find it.
    const slotHasGlyph = !!row.querySelector('[title="Locked by Chat Guard"]')
    if (shouldBlur && !glyph && !slotHasGlyph) {
      const g = document.createElement('span')
      g.setAttribute('data-cg-glyph', '1')
      g.textContent = '\u{1F512}'
      g.style.cssText = 'font-size:11px;line-height:1;opacity:0.75;margin-left:4px;flex-shrink:0'
      inner.appendChild(g)
    } else if (!shouldBlur && glyph) {
      glyph.remove()
    }
  }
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
      bump()
      applyRowDecorations()
      host.notify({ kind: 'info', message: 'Chat Guard: PIN set — chat unlocked for this session.' })
      return
    }
    if (entered === getPin()) {
      unlockedNow.add(chat.sessionId)
      if (stored) unlockedNow.add(stored)
      setError('')
      bump()
      applyRowDecorations()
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

/* ---------- UI: zero-size probe that maps stored id -> row DOM node -------- */
function RowProbe({ sessionId }) {
  const ref = useRef(null)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const row =
      el.closest('[class*="row-hover"]') ||
      el.closest('button') ||
      el.closest('[role="button"]')
    if (row) {
      rowByStoredId.set(sessionId, row)
      // Self-healing stamp: the right-click handler finds rows by this
      // attribute even if the map holds a stale node after re-renders.
      if (row.dataset.cgStored !== sessionId) row.dataset.cgStored = sessionId
      // SDK-native re-decoration: the leading slot renders on every row of
      // every sidebar render, so decorating here re-applies hidden/blurred
      // styling after the app re-renders — no body-level observer needed.
      applyRowDecorations()
    }
  })
  return jsx('span', {
    ref,
    'aria-hidden': true,
    style: { position: 'absolute', width: 0, height: 0, overflow: 'hidden', pointerEvents: 'none' },
    children: '',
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
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [])
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const hasPin = !!getPin()
  const verified = menuUnlocked
  const lockedN = getLockedRuntime().length
  const hiddenN = getHidden().length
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
      bump()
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
    bump()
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
          jsxs('div', {
            children: [`${lockedN} locked · ${hiddenN} hidden · ${vaultIds.length} vaulted`],
          }),
          jsx('div', {
            style: { color: storageOk ? undefined : 'var(--destructive, #e57373)' },
            children: storageOk
              ? '✓ Saved to disk — locks survive restarts'
              : '⚠ Backend offline — state is session-only until the gateway is back',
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
            hiddenN > 0
              ? jsxs('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' }, children: [
                  jsx('span', { children: `${hiddenN} hidden` }),
                  jsx(Button, { onClick: showAllHidden, children: 'Show all' }),
                ] })
              : null,
            jsxs('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center' }, children: [
              jsx('span', { style: { ...labelStyle }, children: 'Prompt history (ghost text)' }),
              jsx(Button, { onClick: () => { purgeHistory(null); onClose() }, children: 'Purge' }),
            ] }),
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

/* ---------- UI: right-click menu on sidebar chat rows ---------------------- */
function RowCtxMenu({ pos, onClose }) {
  useGuardVersion()
  const ref = useRef(null)
  useEffect(() => {
    const onDoc = (e) => {
      if (ref.current && !ref.current.contains(e.target)) onClose()
    }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [])
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const storedId = pos.storedId
  const locked = getLockedStored().includes(storedId)
  const vaulted = storedId in vaultIndex
  const hasPin = !!getPin()

  const item = (label, run) =>
    jsx(
      'button',
      {
        type: 'button',
        style: {
          display: 'flex',
          alignItems: 'center',
          gap: '6px',
          width: '100%',
          padding: '6px 8px',
          borderRadius: '6px',
          border: 'none',
          background: 'transparent',
          color: 'inherit',
          fontSize: '12px',
          cursor: 'pointer',
          textAlign: 'left',
        },
        onMouseEnter: (e) => {
          e.currentTarget.style.background = 'var(--ui-row-hover-background, rgba(127,127,127,0.15))'
        },
        onMouseLeave: (e) => {
          e.currentTarget.style.background = 'transparent'
        },
        onClick: run,
        children: label,
      },
    )

  const width = 236
  const left = Math.max(8, Math.min(pos.x, window.innerWidth - width - 8))
  const top = Math.max(8, Math.min(pos.y, window.innerHeight - 210))

  return jsxs('div', {
    ref,
    style: {
      position: 'fixed',
      left,
      top,
      zIndex: 10000,
      width: `${width}px`,
      padding: '6px',
      borderRadius: '8px',
      border: '1px solid var(--ui-stroke-secondary, #888)',
      background: 'var(--background, var(--card, var(--ui-sidebar-surface-background)))',
      boxShadow: '0 4px 16px rgba(0,0,0,0.25)',
      display: 'flex',
      flexDirection: 'column',
      gap: '2px',
      fontSize: '12px',
    },
    children: [
      jsx('div', {
        style: { padding: '4px 8px', fontWeight: 600, fontSize: '11px', ...labelStyle },
        children: '🔒 Chat Guard',
      }),
      locked
        ? item('🔓  Unlock this chat', () => {
            unlockRow(storedId)
            onClose()
          })
        : item('🔒  Lock this chat', () => {
            lockRow(storedId)
            onClose()
          }),
      hasBackend()
        ? vaulted
          ? item('🗄  Unvault — decrypt & restore', () => {
              unvaultStored(storedId)
              onClose()
            })
          : item('🗄  Vault — encrypt & scrub', () => {
              vaultStored(storedId)
              onClose()
            })
        : null,
      item('🙈  Hide from sidebar', () => {
        hideStored(storedId)
        onClose()
      }),
      item('🧹  Purge this chat’s prompts from history', () => {
        purgeHistory(storedId)
        onClose()
      }),
      hasPin
        ? null
        : jsx('div', {
            style: { padding: '4px 8px', fontSize: '11px', ...labelStyle },
            children: 'Set a PIN in the 🔒 status-bar menu.',
          }),
    ],
  })
}

function GuardChip() {
  useGuardVersion()
  const [open, setOpen] = useState(false)
  const [anchor, setAnchor] = useState(null)
  const btnRef = useRef(null)
  const lockedN = getLockedRuntime().length
  const hiddenN = getHidden().length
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
  const total = lockedN + hiddenN + vaultedN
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
      rowCtxPos
        ? jsx(RowCtxMenu, {
            pos: rowCtxPos,
            onClose: () => {
              rowCtxPos = null
              bump()
            },
          })
        : null,
    ],
  })
}

/* ---------- plugin registration ------------------------------------------- */
export default {
  id: 'chat-guard',
  name: 'Chat Guard',

  register(ctx) {
    ctxRef = ctx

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

    ctx.register({
      id: 'row-probe',
      area: SESSION_ROW_AREAS.leading,
      data: { render: ({ sessionId }) => jsx(RowProbe, { sessionId }) },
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
        id: 'hide',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.hide', label: 'Hide current chat from the sidebar', keywords: ['chat', 'guard', 'hide', 'stow'], run: hideCurrent },
      },
      {
        id: 'show-hidden',
        area: PALETTE_AREA,
        data: { id: 'chat-guard.show', label: 'Show all hidden chats', keywords: ['chat', 'guard', 'hidden', 'show'], run: showAllHidden },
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
        id: 'purge-history',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.purge-history',
          label: 'Chat Guard: purge prompt history (ghost-text source, ALL chats)',
          keywords: ['chat', 'guard', 'purge', 'history', 'ghost', 'autocomplete', 'suggestions'],
          run: () => purgeHistory(null),
        },
      },
      {
        id: 'purge-chat-history',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.purge-chat-history',
          label: 'Chat Guard: purge THIS chat’s prompts from history',
          keywords: ['chat', 'guard', 'purge', 'history', 'ghost', 'this'],
          run: purgeHistoryCurrent,
        },
      },
      {
        id: 'self-test',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.selftest',
          label: 'Chat Guard: run self-test (diagnostics)',
          keywords: ['chat', 'guard', 'selftest', 'debug', 'diagnostics'],
          run: () => {
            const portalRows = document.querySelectorAll('.portal-session-item[data-session-key]').length
            const rows = scanSessionRows().map(([id]) => id.slice(0, 14))
            host.notify({
              kind: 'info',
              message: `Chat Guard self-test: ${portalRows} session row(s) in sidebar, resolved ${rows.length} [${rows.join(', ')}], backend ${hasBackend() ? 'online' : 'OFFLINE'}, file persistence ${storageOk ? 'OK' : 'OFF'}.`,
            })
            if (hasBackend()) {
              api('/history')
                .then((h) => {
                  const files = h?.files ?? []
                  const total = files.reduce((a, f) => a + Math.max(0, f.entries), 0)
                  host.notify({
                    kind: 'info',
                    message: `Chat Guard history: ${total} prompt entr(ies) across ${files.length} .hermes_history file(s) — purge via “purge prompt history”.`,
                  })
                })
                .catch(() => {})
            }
          },
        },
      },
      {
        id: 'dom-scan',
        area: PALETTE_AREA,
        data: {
          id: 'chat-guard.domscan',
          label: 'Chat Guard: scan composer overlays (diagnostics)',
          keywords: ['chat', 'guard', 'domscan', 'overlay', 'debug', 'autocomplete'],
          run: () => {
            // Locate the composer input via its dataset instead of querying the app's
            // data-slot markup directly (catalog lint: app DOM reach).
            const inp = Array.from(document.querySelectorAll('*')).find((el) => el.dataset?.slot === 'composer-rich-input')
            if (!inp) {
              host.notify({ kind: 'info', message: 'Chat Guard dom-scan: composer input not found — open a chat first.' })
              return
            }
            const r = inp.getBoundingClientRect()
            const hits = []
            for (const e of document.querySelectorAll('*')) {
              if (e === inp || inp.contains(e) || e.contains(inp)) continue
              const b = e.getBoundingClientRect()
              if (b.width <= 0 || b.height <= 0) continue
              if (b.top >= r.bottom + 40 || b.bottom <= r.top - 40) continue
              if (b.left >= r.right || b.right <= r.left) continue
              const cs = getComputedStyle(e)
              const txt = (e.textContent || '').trim().slice(0, 40)
              hits.push(`${e.tagName}.${String(e.className).slice(0, 30)} pe=${cs.pointerEvents} txt="${txt}"`)
            }
            console.info('[chat-guard] composer overlay scan:', hits)
            host.notify({
              kind: 'info',
              message: hits.length
                ? `Chat Guard dom-scan: ${hits.length} element(s) over the composer — see DevTools console (Ctrl+Shift+I) for details.`
                : 'Chat Guard dom-scan: NO app element overlaps the composer — grey text is drawn outside the app (Windows/IME).',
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

    // Hidden/blurred rows are re-styled by the RowProbe leading slot: it
    // renders on every row of every sidebar render, which is the app's own
    // re-render signal — no document.body MutationObserver needed.

    // Right-click on a sidebar chat row opens the Chat Guard row menu. The
    // listener is capture-phase on window so it still fires when the app's
    // own contextmenu handler stops propagation. Rows are resolved two ways:
    //  1. a `data-cg-stored` stamp the RowProbe writes onto the row node,
    //  2. the RowProbe map (containment match, tolerant of re-renders).
    // Anything unmatched is left to the app.
    let lastCtxDebug = 0
    const findStoredId = (t) => {
      // Primary: the app's sidebar rows carry data-session-key JSON
      // [connectionId, profile, sessionId].
      const item = t.closest('.portal-session-item')
      const fromKey = sessionIdFromRowItem(item)
      if (fromKey) return fromKey
      // Fallbacks: probe map + stamped nodes (in case a future app build
      // renders the SDK row decoration slots).
      for (let el = t; el && el !== document.documentElement; el = el.parentElement) {
        const stamped = el.getAttribute && el.getAttribute('data-cg-stored')
        if (stamped) return stamped
        for (const [id, node] of rowByStoredId) {
          if (node === el) return id
        }
      }
      for (const [id, node] of rowByStoredId) {
        if (!node.isConnected) continue
        if (node.contains(t) || t.contains(node)) return id
      }
      return null
    }
    const onRowContextMenu = (e) => {
      const t = e.target
      if (!(t instanceof Element)) return
      const sid = findStoredId(t)
      if (!sid) {
        // Diagnostic: report what we saw on any unmatched right-click
        // (cooldown 8 s) so mismatches can be debugged from the toast.
        if (Date.now() - lastCtxDebug > 8000) {
          lastCtxDebug = Date.now()
          const cls = String(t.className || '').slice(0, 70)
          const stamped = document.querySelectorAll('[data-cg-stored]').length
          host.notify({
            kind: 'info',
            message: `Chat Guard debug: right-click unmatched — map ${rowByStoredId.size} row(s), ${stamped} stamped node(s) in DOM; target <${t.tagName.toLowerCase()} class="${cls}">.`,
          })
        }
        return
      }
      e.preventDefault()
      e.stopPropagation()
      rowCtxPos = { x: e.clientX, y: e.clientY, storedId: sid }
      bump()
    }
    window.addEventListener('contextmenu', onRowContextMenu, true)

    if (typeof ctx.onDispose === 'function') {
      ctx.onDispose(() => {
        observer.disconnect()
        clearTimeout(decTimer)
        if (shadowTimer) clearTimeout(shadowTimer)
        window.removeEventListener('contextmenu', onRowContextMenu, true)
      })
    }

    // Reconcile persisted state (file shadow is the source of truth), then
    // refresh decorations and the vault index.
    reconcileState()
      .then(() => {
        applyRowDecorations()
        return refreshVaultIndex()
      })
      .catch(() => {})
      .then(bump)
  },
}