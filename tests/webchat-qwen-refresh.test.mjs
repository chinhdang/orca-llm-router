// Qwen access-token refresh against an in-process fake auth + chat server.
// No real network: every request goes to a loopback http server.
import assert from 'node:assert/strict'
import http from 'node:http'
import test from 'node:test'

import { QwenWebTransport, normalizeCredential } from '../worker/webchat/qwen.mjs'
import { decodeJwtExp, replaceCookieValue, qwenRefreshStatus, resetQwenRefreshState, _resetQwenRefreshState } from '../worker/webchat/qwen-refresh.mjs'

const NOW = 1_800_000_000_000
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
let jwtCounter = 0
const jwt = (expSec) => `${b64({ alg: 'HS256' })}.${b64({ exp: expSec, n: ++jwtCounter })}.sig`
const accessIn = (sec) => jwt(Math.floor(NOW / 1000) + sec)

async function fakeQwen({ refreshOutcome = 'ok', initialRefresh = 'rt-0', validAccess = [], refreshDelayMs = 0, refreshTtl = 900, rejectChat = false } = {}) {
  const state = {
    refreshCalls: 0,
    chatCalls: 0,
    currentRefresh: initialRefresh,
    validAccess: new Set(validAccess),
    refreshHeaders: [],
    refreshCookies: [],
    issued: [],
    outcome: refreshOutcome,
  }
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x')
    if (url.pathname === '/api/v2/auths/refresh') {
      state.refreshCalls++
      state.refreshHeaders.push(req.headers)
      state.refreshCookies.push(req.headers.cookie || '')
      if (refreshDelayMs) await new Promise((r) => setTimeout(r, refreshDelayMs))
      res.setHeader('content-type', 'application/json')
      if (state.outcome === 'success-false') {
        res.end(JSON.stringify({ success: false, data: { code: 'Bad_Request', details: 'Invalid request header' } }))
        return
      }
      if (state.outcome === 'network') { req.socket.destroy(); return }
      const cookieRt = /(?:^|;\s*)refresh_token=([^;]+)/.exec(req.headers.cookie || '')?.[1]
      if (cookieRt !== state.currentRefresh) {
        res.end(JSON.stringify({ success: false, data: { code: 'Unauthorized', details: 'stale refresh token' } }))
        return
      }
      const access = accessIn(refreshTtl)
      const rotated = `rt-${state.issued.length + 1}`
      state.issued.push({ access, rotated })
      state.currentRefresh = rotated
      state.validAccess.add(access)
      res.end(JSON.stringify({ success: true, request_id: 'r', data: { access_token: access, refresh_token: rotated, id: 'acct-id-1', email: 'person@example.invalid', name: 'Person Name' } }))
      return
    }
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization || '')?.[1]
    if (rejectChat || !state.validAccess.has(bearer)) {
      res.statusCode = 401
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ success: false, data: { code: 'Unauthorized', details: 'token expired' } }))
      return
    }
    if (url.pathname === '/api/v2/chats/new') {
      state.chatCalls++
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ success: true, data: { id: `chat-${state.chatCalls}` } }))
      return
    }
    if (url.pathname === '/api/v2/chat/completions') {
      res.setHeader('content-type', 'text/event-stream')
      res.end(`data: ${JSON.stringify({ choices: [{ delta: { phase: 'answer', content: 'ok' } }], response_id: 'resp-1' })}\n\n`)
      return
    }
    res.statusCode = 404
    res.end('{}')
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  state.baseUrl = `http://127.0.0.1:${server.address().port}`
  state.close = () => new Promise((r) => { server.closeAllConnections?.(); server.close(r) })
  return state
}

function makeTransport(fake, { token, refresh = 'rt-0', cookie, credKey = 'k', logs = [], store, extra = {}, persistRetryDelaysMs = [1, 1], persistFn } = {}) {
  const creds = {
    token,
    cookie: cookie ?? `cna=abc; refresh_token=${refresh}; token=${token}`,
    bx_ua: 'bxua-value', bx_umidtoken: 'umid-value', spa_version: '0.9.9',
    baseUrl: fake.baseUrl,
    ...extra,
  }
  const persisted = store ?? { writes: [], value: null }
  const transport = new QwenWebTransport({
    creds, now: () => NOW, log: (m) => logs.push(m),
    credentialId: credKey,
    persistRetryDelaysMs,
    persistCredentials: persistFn ?? (async (next) => { persisted.writes.push(next); persisted.value = next }),
  })
  return { transport, persisted, logs }
}
const newSession = () => ({ id: null, parentMessageId: null, createdAt: null, messageCount: 0 })
const run = (t) => t.forwardOnce(newSession(), { model: 'qwen3-max', prompt: 'hi', freshPrompt: 'hi' })

test('helpers: jwt exp decode and cookie value replacement', () => {
  assert.equal(decodeJwtExp(accessIn(10)), Math.floor(NOW / 1000) + 10)
  assert.equal(decodeJwtExp('not-a-jwt'), null)
  assert.equal(decodeJwtExp(''), null)
  assert.equal(replaceCookieValue('a=1; refresh_token=old; b=2', 'refresh_token', 'new'), 'a=1; refresh_token=new; b=2')
  assert.equal(replaceCookieValue('a=1', 'refresh_token', 'new'), 'a=1')
})

test('normalizeCredential keeps an explicit refresh_token field', () => {
  assert.equal(normalizeCredential({ token: 't', refresh_token: 'rt' }).refresh_token, 'rt')
  assert.equal(normalizeCredential({ token: 't' }).refresh_token, '')
})

test('fresh token: no refresh', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(900)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  const { transport, persisted } = makeTransport(fake, { token })
  const out = await run(transport)
  assert.equal(out.content, 'ok')
  assert.equal(fake.refreshCalls, 0)
  assert.equal(persisted.writes.length, 0)
})

test('token near expiry: refresh, persist, then request with the new token', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(60)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  const { transport, persisted, logs } = makeTransport(fake, { token })
  const out = await run(transport)
  assert.equal(out.content, 'ok')
  assert.equal(fake.refreshCalls, 1)
  assert.equal(persisted.writes.length, 1)
  const saved = persisted.value
  assert.equal(saved.token, fake.issued[0].access)
  assert.equal(saved.refresh_token, 'rt-1')
  assert.match(saved.cookie, /refresh_token=rt-1/)
  assert.ok(saved.cookie.includes(`token=${fake.issued[0].access}`))
  assert.ok(saved.cookie.includes('cna=abc'))
  // request headers of the refresh call
  const h = fake.refreshHeaders[0]
  assert.equal(h.authorization, undefined)
  assert.equal(h.version, '0.9.9')
  assert.equal(h['bx-ua'], 'bxua-value')
  assert.equal(h['bx-umidtoken'], 'umid-value')
  assert.equal(h.source, 'web')
  assert.ok(h['x-request-id'])
  assert.ok(h['x-request-origin'])
  assert.ok(h.referer)
  assert.ok(h.timezone)
  assert.ok(logs.some((l) => /refresh/i.test(l)))
})

test('401 triggers one refresh and one retry', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600) // looks fresh, but the server rejects it
  const fake = await fakeQwen({ validAccess: [] })
  t.after(fake.close)
  const { transport, persisted } = makeTransport(fake, { token })
  const out = await run(transport)
  assert.equal(out.content, 'ok')
  assert.equal(fake.refreshCalls, 1)
  assert.equal(persisted.writes.length, 1)
})

test('401 then refresh failure: one 401 naming the reason, no loop, credentials unchanged', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen({ refreshOutcome: 'success-false' })
  t.after(fake.close)
  const { transport, persisted } = makeTransport(fake, { token })
  const before = JSON.stringify(transport.creds)
  await assert.rejects(() => run(transport), (e) => {
    assert.equal(e.status, 401)
    assert.match(e.message, /refresh/i)
    assert.match(e.message, /Bad_Request/)
    return true
  })
  assert.equal(fake.refreshCalls, 1)
  assert.equal(persisted.writes.length, 0)
  assert.equal(JSON.stringify(transport.creds), before)
})

test('HTTP 200 with success:false is a failed refresh; next attempt within 60s does not call auth', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ refreshOutcome: 'success-false' })
  t.after(fake.close)
  const a = makeTransport(fake, { token })
  await assert.rejects(() => run(a.transport), (e) => e.status === 401)
  const callsAfterFirst = fake.refreshCalls
  assert.equal(callsAfterFirst, 1)
  const b = makeTransport(fake, { token })
  await assert.rejects(() => run(b.transport), (e) => e.status === 401 && /refresh/i.test(e.message))
  assert.equal(fake.refreshCalls, callsAfterFirst)
  // after the backoff window the refresh is attempted again
  let later = NOW + 61_000
  const c = makeTransport(fake, { token })
  c.transport.now = () => later
  await assert.rejects(() => run(c.transport), (e) => e.status === 401)
  assert.equal(fake.refreshCalls, callsAfterFirst + 1)
})

test('network error during refresh: 401 with a reason, credentials unchanged', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen({ refreshOutcome: 'network' })
  t.after(fake.close)
  const { transport, persisted } = makeTransport(fake, { token })
  await assert.rejects(() => run(transport), (e) => e.status === 401 && /refresh/i.test(e.message) && /network/i.test(e.message))
  assert.equal(persisted.writes.length, 0)
})

test('no refresh token: 401 does not call auth', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen()
  t.after(fake.close)
  const { transport } = makeTransport(fake, { token, cookie: 'cna=abc' })
  await assert.rejects(() => run(transport), (e) => e.status === 401 && !/refresh/i.test(e.message))
  assert.equal(fake.refreshCalls, 0)
})

test('explicit refresh_token field is used when the cookie lacks one', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], initialRefresh: 'rt-field' })
  t.after(fake.close)
  const { transport, persisted } = makeTransport(fake, { token, cookie: 'cna=abc', extra: { refresh_token: 'rt-field' } })
  const out = await run(transport)
  assert.equal(out.content, 'ok')
  assert.equal(persisted.value.refresh_token, 'rt-1')
})

test('two concurrent requests share exactly one refresh', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], refreshDelayMs: 80 })
  t.after(fake.close)
  const a = makeTransport(fake, { token })
  const b = makeTransport(fake, { token })
  const [ra, rb] = await Promise.all([run(a.transport), run(b.transport)])
  assert.equal(ra.content, 'ok')
  assert.equal(rb.content, 'ok')
  assert.equal(fake.refreshCalls, 1)
})

test('rotation is persisted: the next refresh uses the new refresh token', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], refreshTtl: 30 })
  t.after(fake.close)
  const first = makeTransport(fake, { token })
  await run(first.transport)
  // a later request starts from what was persisted
  const second = makeTransport(fake, { token: first.persisted.value.token, cookie: first.persisted.value.cookie })
  second.transport.now = () => NOW + 61_000
  await run(second.transport)
  assert.equal(fake.refreshCalls, 2)
  assert.match(fake.refreshCookies[1], /refresh_token=rt-1/)
  assert.equal(second.persisted.value.refresh_token, 'rt-2')
})

test('a request holding stale credentials adopts the newer refreshed ones instead of reusing a rotated-out refresh token', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  const stale = makeTransport(fake, { token })
  const winner = makeTransport(fake, { token })
  await run(winner.transport)
  const out = await run(stale.transport)
  assert.equal(out.content, 'ok')
  assert.equal(fake.refreshCalls, 1)
})

test('no refresh without a persist hook (token would be lost)', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  const transport = new QwenWebTransport({ creds: { token, cookie: 'refresh_token=rt-0', baseUrl: fake.baseUrl }, now: () => NOW })
  const out = await run(transport)
  assert.equal(out.content, 'ok')
  assert.equal(fake.refreshCalls, 0)
})

test('no secret appears in logs or error messages', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const okFake = await fakeQwen({ validAccess: [token] })
  t.after(okFake.close)
  const ok = makeTransport(okFake, { token })
  await run(ok.transport)
  const failFake = await fakeQwen({ refreshOutcome: 'success-false' })
  t.after(failFake.close)
  _resetQwenRefreshState()
  const bad = makeTransport(failFake, { token: accessIn(600), credKey: 'other' })
  let message = ''
  await run(bad.transport).catch((e) => { message = e.message })
  const secrets = [token, 'rt-0', 'rt-1', okFake.issued[0].access, 'person@example.invalid', 'Person Name', 'acct-id-1', 'bxua-value', 'umid-value']
  const text = [...ok.logs, ...bad.logs, message].join('\n')
  for (const s of secrets) assert.ok(!text.includes(s), `leaked ${s.slice(0, 8)}`)
  assert.ok(message.length > 0)
})

// Sequential requests as the sidecar makes them: every request builds a new
// transport from whatever the vault holds.
async function sequential(fake, first, count, { clock = () => NOW } = {}) {
  let vault = { token: first.token, cookie: first.cookie }
  const errors = []
  for (let i = 0; i < count; i++) {
    const { transport, persisted } = makeTransport(fake, { token: vault.token, cookie: vault.cookie, credKey: 'seq' })
    transport.now = clock
    try { await run(transport) } catch (e) { errors.push(e) }
    if (persisted.value) vault = { token: persisted.value.token, cookie: persisted.value.cookie }
  }
  return errors
}

test('clock far ahead of the issuer: five requests make at most one refresh', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], refreshTtl: 30 })
  t.after(fake.close)
  const errors = await sequential(fake, { token, cookie: `refresh_token=rt-0; token=${token}` }, 5)
  assert.equal(errors.length, 0)
  assert.ok(fake.refreshCalls <= 1, `refreshCalls=${fake.refreshCalls}`)
})

test('valid token but chat keeps returning 401: five requests make at most one refresh', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen({ rejectChat: true })
  t.after(fake.close)
  const errors = await sequential(fake, { token, cookie: `refresh_token=rt-0; token=${token}` }, 5)
  assert.equal(errors.length, 5)
  assert.ok(errors.every((e) => e.status === 401))
  assert.ok(fake.refreshCalls <= 1, `refreshCalls=${fake.refreshCalls}`)
})

test('a refresh is allowed again once the cooldown has passed', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], refreshTtl: 30 })
  t.after(fake.close)
  let clock = NOW
  await sequential(fake, { token, cookie: `refresh_token=rt-0; token=${token}` }, 2, { clock: () => clock })
  assert.equal(fake.refreshCalls, 1)
  clock = NOW + 61_000
  // the token issued above has expired by now, so a request refreshes again
  const latest = fake.issued[0].access
  const { transport } = makeTransport(fake, { token: latest, cookie: `refresh_token=${fake.currentRefresh}; token=${latest}`, credKey: 'seq' })
  transport.now = () => clock
  await run(transport)
  assert.equal(fake.refreshCalls, 2)
})

test('a failed save is retried, then succeeds without being flagged', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  let attempts = 0
  const saved = []
  const { transport } = makeTransport(fake, {
    token,
    persistFn: async (next) => { attempts++; if (attempts < 3) throw new Error('vault busy'); saved.push(next) },
  })
  await run(transport)
  assert.equal(attempts, 3)
  assert.equal(saved.length, 1)
  assert.equal(qwenRefreshStatus('k').needsSave, false)
})

test('a save that keeps failing is flagged, retried on the next request, and never logged with values', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  const logs = []
  const first = makeTransport(fake, { token, logs, persistFn: async () => { throw new Error('vault down') } })
  const out = await run(first.transport)
  assert.equal(out.content, 'ok') // the in-memory pair keeps serving requests
  assert.equal(qwenRefreshStatus('k').needsSave, true)
  const rotated = fake.issued[0]
  // next request: the vault still holds the rotated-out pair; the pending pair is saved first
  const writes = []
  const second = makeTransport(fake, { token, logs, persistFn: async (next) => { writes.push(next) } })
  const out2 = await run(second.transport)
  assert.equal(out2.content, 'ok')
  assert.equal(fake.refreshCalls, 1)
  assert.equal(writes.length, 1)
  assert.equal(writes[0].token, rotated.access)
  assert.equal(writes[0].refresh_token, rotated.rotated)
  assert.equal(qwenRefreshStatus('k').needsSave, false)
  const text = logs.join('\n')
  for (const v of [token, rotated.access, rotated.rotated, 'rt-0']) assert.ok(!text.includes(v))
})

test('no refresh token: the 401 message is exactly what it was without refresh support', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen()
  t.after(fake.close)
  const withRefresh = makeTransport(fake, { token, cookie: 'cna=abc' })
  const legacy = new QwenWebTransport({ creds: { token, cookie: 'cna=abc', baseUrl: fake.baseUrl }, now: () => NOW })
  const a = await run(withRefresh.transport).catch((e) => e)
  const b = await run(legacy).catch((e) => e)
  assert.equal(a.status, 401)
  assert.equal(a.message, b.message)
  assert.equal(a.type, b.type)
})

// A newly pasted login is a different refresh-token line than the one the
// in-memory state was derived from.
function pasteNewLogin(fake, refresh = 'rt-new') {
  const token = accessIn(600)
  fake.currentRefresh = refresh
  fake.validAccess.add(token)
  return { token, cookie: `cna=abc; refresh_token=${refresh}; token=${token}` }
}

test('a pending save is dropped when a new login is pasted: the old pair is never written back', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  await run(makeTransport(fake, { token, persistFn: async () => { throw new Error('vault down') } }).transport)
  assert.equal(qwenRefreshStatus('k').needsSave, true)
  const login = pasteNewLogin(fake)
  const writes = []
  const next = makeTransport(fake, { ...login, persistFn: async (c) => { writes.push(c) } })
  const out = await run(next.transport)
  assert.equal(out.content, 'ok')
  assert.equal(writes.length, 0)
  assert.equal(qwenRefreshStatus('k').needsSave, false)
  assert.equal(next.transport.creds.token, login.token)
})

test('after a re-paste neither the cooldown nor the failure backoff blocks the first request', async (t) => {
  _resetQwenRefreshState()
  const fake = await fakeQwen({ validAccess: [] })
  t.after(fake.close)
  // cooldown: a refresh just succeeded
  const t1 = accessIn(30)
  fake.validAccess.add(t1)
  await run(makeTransport(fake, { token: t1 }).transport)
  assert.equal(fake.refreshCalls, 1)
  pasteNewLogin(fake, 'rt-b')
  let expiring = accessIn(30); fake.validAccess.add(expiring)
  await run(makeTransport(fake, { token: expiring, cookie: `refresh_token=rt-b; token=${expiring}` }).transport)
  assert.equal(fake.refreshCalls, 2, 'cooldown blocked the re-pasted login')
  // backoff: a refresh just failed
  _resetQwenRefreshState()
  fake.outcome = 'success-false'
  const t2 = accessIn(30); fake.validAccess.add(t2)
  const c0 = fake.refreshCalls
  await run(makeTransport(fake, { token: t2, cookie: `refresh_token=rt-old; token=${t2}` }).transport)
  assert.equal(fake.refreshCalls, c0 + 1, 'the failing refresh must have been attempted')
  fake.outcome = 'ok'
  const before = fake.refreshCalls
  pasteNewLogin(fake, 'rt-c')
  expiring = accessIn(30); fake.validAccess.add(expiring)
  await run(makeTransport(fake, { token: expiring, cookie: `refresh_token=rt-c; token=${expiring}` }).transport)
  assert.equal(fake.refreshCalls, before + 1, 'backoff blocked the re-pasted login')
})

test('resetQwenRefreshState clears a credential so paste and capture start clean', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  await run(makeTransport(fake, { token, persistFn: async () => { throw new Error('down') } }).transport)
  assert.equal(qwenRefreshStatus('k').needsSave, true)
  resetQwenRefreshState('k')
  assert.equal(qwenRefreshStatus('k').needsSave, false)
})

test('refresh 1 save fails, refresh 2 save succeeds: the next request writes nothing', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token], refreshTtl: 30 })
  t.after(fake.close)
  await run(makeTransport(fake, { token, persistFn: async () => { throw new Error('vault down') } }).transport)
  assert.equal(qwenRefreshStatus('k').needsSave, true)
  const p1 = fake.issued[0]
  // refresh 2 starts from the in-memory pair, 61 s later, and saves fine
  // The vault is still down for the pending-pair retry at request start and back up for the refresh save.
  let calls = 0
  const holder = { value: null }
  const second = makeTransport(fake, {
    token: p1.access, cookie: `refresh_token=${p1.rotated}; token=${p1.access}`,
    persistFn: async (c) => { if (++calls === 1) throw new Error('still down'); holder.value = c },
  })
  second.transport.now = () => NOW + 61_000
  await run(second.transport)
  assert.equal(fake.refreshCalls, 2)
  assert.equal(holder.value.refresh_token, 'rt-2')
  assert.equal(qwenRefreshStatus('k').needsSave, false)
  // next request reads what the vault now holds and must not write anything
  const writes = []
  const third = makeTransport(fake, { token: holder.value.token, cookie: holder.value.cookie, persistFn: async (c) => { writes.push(c) } })
  third.transport.now = () => NOW + 62_000
  await run(third.transport)
  assert.equal(writes.length, 0)
})

test('a refresh in flight when a new login is pasted never writes its result over the new login', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(30)
  const fake = await fakeQwen({ validAccess: [token] })
  t.after(fake.close)
  let release
  const gate = new Promise((r) => { release = r })
  let held = false
  const heldFetch = async (url, init) => {
    if (String(url).includes('/auths/refresh')) { held = true; await gate }
    return fetch(url, init)
  }
  const vault = { value: { token: 'NEW1', cookie: 'refresh_token=rt-new' }, writes: 0 }
  const first = new QwenWebTransport({
    creds: { token, cookie: `cna=abc; refresh_token=rt-0; token=${token}`, baseUrl: fake.baseUrl, spa_version: '1' },
    fetchFn: heldFetch, now: () => NOW, credentialId: 'k', persistRetryDelaysMs: [1, 1],
    persistCredentials: async (c) => { vault.writes++; vault.value = c },
  })
  const pending = run(first).catch((e) => e)
  while (!held) await new Promise((r) => setTimeout(r, 2))
  // the person pastes a new login while the refresh is still in flight
  resetQwenRefreshState('k')
  release()
  const out = await pending
  assert.equal(vault.writes, 0, 'the old rotated pair was written over the new login')
  assert.equal(vault.value.token, 'NEW1')
  assert.equal(qwenRefreshStatus('k').needsSave, false)
  assert.ok(out && (out.content === 'ok' || out instanceof Error))
})
