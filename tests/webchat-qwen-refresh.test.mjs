// Qwen access-token refresh against an in-process fake auth + chat server.
// No real network: every request goes to a loopback http server.
import assert from 'node:assert/strict'
import http from 'node:http'
import test from 'node:test'

import { QwenWebTransport, normalizeCredential } from '../worker/webchat/qwen.mjs'
import { decodeJwtExp, replaceCookieValue, _resetQwenRefreshState } from '../worker/webchat/qwen-refresh.mjs'

const NOW = 1_800_000_000_000
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
let jwtCounter = 0
const jwt = (expSec) => `${b64({ alg: 'HS256' })}.${b64({ exp: expSec, n: ++jwtCounter })}.sig`
const accessIn = (sec) => jwt(Math.floor(NOW / 1000) + sec)

async function fakeQwen({ refreshOutcome = 'ok', initialRefresh = 'rt-0', validAccess = [], refreshDelayMs = 0, refreshTtl = 900 } = {}) {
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
    if (!state.validAccess.has(bearer)) {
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

function makeTransport(fake, { token, refresh = 'rt-0', cookie, credKey = 'k', logs = [], store, extra = {} } = {}) {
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
    persistCredentials: async (next) => { persisted.writes.push(next); persisted.value = next },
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

test('no refresh token: 401 names the reason without calling auth', async (t) => {
  _resetQwenRefreshState()
  const token = accessIn(600)
  const fake = await fakeQwen()
  t.after(fake.close)
  const { transport } = makeTransport(fake, { token, cookie: 'cna=abc' })
  await assert.rejects(() => run(transport), (e) => e.status === 401 && /refresh token/i.test(e.message))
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
