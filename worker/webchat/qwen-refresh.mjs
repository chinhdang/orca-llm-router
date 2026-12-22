// Qwen access-token refresh.
//
// The web access token (a JWT) lives about 15 minutes. The long-lived
// credential is the httpOnly `refresh_token` cookie; GET <auth>/api/v2/auths/refresh
// exchanges it for a new access token and rotates the refresh token. Because
// the refresh token rotates on every call, the new pair is persisted before the
// new access token is used, only one refresh is in flight per credential, and a
// failed refresh backs off so the auth endpoint is never hammered.
//
// Nothing in this file logs or returns token, cookie or account values.

import crypto from 'node:crypto'

export const REFRESH_SKEW_MS = 120_000
export const REFRESH_BACKOFF_MS = 60_000
// Minimum gap between two successful refreshes of one credential.
export const REFRESH_COOLDOWN_MS = 60_000
const DEFAULT_SAVE_RETRY_DELAYS_MS = [200, 800, 2_000]
const REFRESH_TIMEOUT_MS = 15_000
const DEFAULT_AUTH_URL = 'https://auth.qwen.ai'
const DEFAULT_CHAT_HOST = 'chat.qwen.ai'
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36'

const REASON_TEXT = {
  no_refresh_token: 'no refresh token is stored',
  refresh_backoff: 'a recent refresh failed, waiting before retrying',
  recently_refreshed: 'the token was refreshed moments ago',
  network_error: 'network error reaching the auth endpoint',
  timeout: 'the auth endpoint timed out',
  waf_or_captcha: 'the auth endpoint returned a WAF or captcha page',
  invalid_response: 'the auth endpoint returned an unreadable response',
}

// Reasons that leave the original error message untouched: nothing was
// attempted, so there is nothing new to report.
const SILENT_REASONS = new Set(['no_refresh_token', 'recently_refreshed', 'credentials_changed'])
export const isSilentRefreshReason = (reason) => SILENT_REASONS.has(reason)

// credential id -> { inflight, failedAt, okAt, latest, pendingSave, saving, known }
// `known` holds the refresh tokens that belong to this credential's login; a
// stored credential carrying none of them is a different (re-pasted) login.
const states = new Map()
export function _resetQwenRefreshState() { states.clear() }

/** Forget everything learned about a credential (called when a login is pasted or captured). */
export function resetQwenRefreshState(id) { states.delete(id) }

/**
 * Drop refresh state that belongs to a previous login. Call with the
 * credentials as currently stored, before using them.
 */
export function reconcileQwenRefreshState({ id, creds }) {
  const state = states.get(id)
  if (!state || !state.known.size) return
  if (!state.known.has(refreshTokenOf(creds))) states.delete(id)
}

/** Safe-to-show status: whether the latest refreshed pair still has to be written to the vault. */
export function qwenRefreshStatus(id) {
  const s = states.get(id)
  return { needsSave: Boolean(s && s.pendingSave) }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

async function saveWithRetry(persist, next, delays, stillCurrent = () => true) {
  for (let attempt = 0; ; attempt++) {
    if (!stillCurrent()) return true // a different login was stored meanwhile; nothing to save
    try { await persist(next); return true } catch {
      if (attempt >= delays.length) return false
      await sleep(delays[attempt])
    }
  }
}

/** Retry a save that previously failed; a no-op when nothing is pending. */
export async function flushPendingQwenSave({ id, persist, log = () => {} }) {
  const state = states.get(id)
  if (!state || !state.pendingSave || typeof persist !== 'function') return
  if (!state.saving) {
    const pending = state.pendingSave.pair
    state.saving = (async () => {
      try {
        await persist(pending)
        if (state.pendingSave && state.pendingSave.pair === pending) state.pendingSave = null
        log('[qwen-web] refreshed credentials saved to the secret store')
      } catch {
        log('[qwen-web] refreshed credentials still could not be saved to the secret store')
      }
    })().finally(() => { state.saving = null })
  }
  await state.saving
}

function stateFor(id) {
  let s = states.get(id)
  if (!s) { s = { inflight: null, failedAt: 0, okAt: 0, latest: null, pendingSave: null, saving: null, known: new Set() }; states.set(id, s) }
  return s
}

export function decodeJwtExp(token) {
  const parts = String(token || '').split('.')
  if (parts.length < 2) return null
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return Number.isFinite(payload?.exp) ? payload.exp : null
  } catch { return null }
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

export function readCookieValue(cookie, name) {
  const m = new RegExp(`(?:^|;\\s*)${escapeRe(name)}=([^;]*)`).exec(String(cookie || ''))
  return m ? m[1] : ''
}

/** Replace the value of an existing cookie; a missing cookie is left untouched. */
export function replaceCookieValue(cookie, name, value) {
  const re = new RegExp(`((?:^|;\\s*)${escapeRe(name)}=)[^;]*`)
  return String(cookie || '').replace(re, (_, prefix) => `${prefix}${value}`)
}

export function refreshTokenOf(creds) {
  return readCookieValue(creds.cookie, 'refresh_token') || String(creds.refresh_token || '')
}

export function reasonText(reason) {
  return REASON_TEXT[reason] || reason
}

function authBaseUrl(baseUrl) {
  try {
    const u = new URL(baseUrl)
    if (u.hostname === DEFAULT_CHAT_HOST) return DEFAULT_AUTH_URL
    return u.origin
  } catch { return DEFAULT_AUTH_URL }
}

function safeCode(value) {
  return String(value || 'unknown').replace(/[^\w.-]/g, '').slice(0, 40) || 'unknown'
}

async function callRefresh({ creds, fetchFn, now }) {
  const refresh = refreshTokenOf(creds)
  let cookie = creds.cookie
  if (!readCookieValue(cookie, 'refresh_token')) cookie = [cookie, `refresh_token=${refresh}`].filter(Boolean).join('; ')
  const headers = {
    Accept: 'application/json, text/plain, */*',
    'Accept-Language': 'en-US,en;q=0.9',
    Referer: `${creds.baseUrl}/`,
    Timezone: new Date(now()).toString().replace(/\s*\(.*\)$/, ''),
    'User-Agent': USER_AGENT,
    Version: creds.spa_version,
    'X-Request-Id': crypto.randomUUID(),
    'bx-umidtoken': creds.bx_umidtoken,
    source: 'web',
    'x-request-origin': creds.baseUrl,
    Cookie: cookie,
  }
  if (creds.bx_ua) headers['bx-ua'] = creds.bx_ua
  let resp
  let text
  try {
    resp = await fetchFn(`${authBaseUrl(creds.baseUrl)}/api/v2/auths/refresh`, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(REFRESH_TIMEOUT_MS),
    })
    text = await resp.text()
  } catch (e) {
    return { ok: false, reason: e && (e.name === 'TimeoutError' || e.name === 'AbortError') ? 'timeout' : 'network_error' }
  }
  const contentType = (resp.headers && resp.headers.get && resp.headers.get('content-type')) || ''
  if (contentType.includes('text/html') || /^\s*<(?:!doctype|html)/i.test(text)) return { ok: false, reason: 'waf_or_captcha' }
  let json = null
  try { json = JSON.parse(text) } catch { /* handled below */ }
  if (!json || typeof json !== 'object') return { ok: false, reason: resp.ok ? 'invalid_response' : `http_${resp.status}` }
  if (json.success !== true) return { ok: false, reason: `rejected (${safeCode(json.data && json.data.code)})` }
  const access = json.data && json.data.access_token
  if (typeof access !== 'string' || !access) return { ok: false, reason: 'invalid_response' }
  const rotated = typeof json.data.refresh_token === 'string' && json.data.refresh_token ? json.data.refresh_token : refresh
  return { ok: true, access, refresh: rotated }
}

/**
 * Refresh the credential identified by `id`. Returns { ok, creds?, reason?,
 * refreshed? }. Concurrent callers share one upstream call; a caller holding
 * credentials older than the latest refreshed pair adopts that pair instead of
 * spending an already rotated-out refresh token.
 */
export async function refreshQwenCredentials({ id, creds, fetchFn, persist, now, log = () => {}, saveRetryDelaysMs = DEFAULT_SAVE_RETRY_DELAYS_MS }) {
  const state = stateFor(id)
  const latest = state.latest
  if (latest && latest.token !== creds.token && (decodeJwtExp(latest.token) ?? 0) > (decodeJwtExp(creds.token) ?? 0)) {
    return { ok: true, creds: latest, refreshed: false }
  }
  if (state.inflight) return state.inflight
  if (state.okAt && now() - state.okAt < REFRESH_COOLDOWN_MS) return { ok: false, reason: 'recently_refreshed' }
  if (state.failedAt && now() - state.failedAt < REFRESH_BACKOFF_MS) return { ok: false, reason: 'refresh_backoff' }
  const usedRefresh = refreshTokenOf(creds)
  if (!usedRefresh) return { ok: false, reason: 'no_refresh_token' }
  state.known.add(usedRefresh)

  state.inflight = (async () => {
    const out = await callRefresh({ creds, fetchFn, now })
    // A login pasted or captured while this call was in flight resets the map
    // entry; its result belongs to the previous login and must not be saved.
    if (states.get(id) !== state) return { ok: false, reason: 'credentials_changed' }
    if (!out.ok) {
      state.failedAt = now()
      log(`[qwen-web] token refresh failed: ${out.reason}`)
      return { ok: false, reason: out.reason }
    }
    state.failedAt = 0
    state.okAt = now()
    let cookie = replaceCookieValue(creds.cookie, 'refresh_token', out.refresh)
    cookie = replaceCookieValue(cookie, 'token', out.access)
    const next = { ...creds, token: out.access, refresh_token: out.refresh, cookie }
    state.latest = next
    state.known.add(out.refresh)
    // The refresh token already rotated upstream, so a pair that cannot be saved
    // is kept in memory, flagged, and saved again on the next request.
    const saved = await saveWithRetry(persist, next, saveRetryDelaysMs, () => states.get(id) === state)
    if (saved) {
      state.pendingSave = null
    } else {
      state.pendingSave = { pair: next }
      log('[qwen-web] refreshed credentials could not be saved to the secret store; will retry on the next request')
    }
    const exp = decodeJwtExp(out.access)
    log(`[qwen-web] access token refreshed${exp ? `; new token expires in ${Math.max(0, Math.round(exp - now() / 1000))}s` : ''}`)
    return { ok: true, creds: next, refreshed: true }
  })().finally(() => { state.inflight = null })
  return state.inflight
}
