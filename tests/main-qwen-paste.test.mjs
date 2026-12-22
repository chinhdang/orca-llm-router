// Wiring of the Qwen credential handlers in worker/main.mjs: pasting or
// capturing a login must clear the credential's refresh state. The upstream is
// a stubbed fetch; nothing reaches a real endpoint.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import { refreshQwenCredentials, qwenRefreshStatus } from '../worker/webchat/qwen-refresh.mjs'

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const jwt = (exp) => `${b64({ alg: 'none' })}.${b64({ exp })}.sig`

function makeOrca() {
  const store = new Map()
  const secrets = new Map()
  const handlers = new Map()
  const clone = (v) => JSON.parse(JSON.stringify(v))
  return {
    secrets, handlers,
    orca: {
      storage: { get: async (k) => (store.has(k) ? clone(store.get(k)) : null), set: async (k, v) => { store.set(k, clone(v)) } },
      settings: { get: async () => ({ enabled: false, port: 18080, bindHost: '127.0.0.1', timeoutMs: 600000, retries: 2, baseDelayMs: 0 }) },
      secrets: { get: async (k) => (secrets.has(k) ? secrets.get(k) : null), set: async (k, v) => { secrets.set(k, v) }, delete: async (k) => { secrets.delete(k) } },
      host: { call: async () => null },
      panels: { handle: (n, f) => handlers.set(n, f), post: () => {} },
      commands: { register: () => {} }, hooks: { on: () => {} }, events: { on: () => {} }, log: () => {},
    },
  }
}

test('pasting a Qwen login clears the credential refresh state', async () => {
  const { orca, handlers, secrets } = makeOrca()
  const { default: activate } = await import('../worker/main.mjs')
  await activate(orca)
  const sk = 'qwen-paste-test'
  // a refresh whose save failed leaves a pending pair for this credential
  const exp = Math.floor(Date.now() / 1000) + 30
  const oldToken = jwt(exp)
  const stubFetch = async () => new Response(JSON.stringify({ success: true, data: { access_token: jwt(exp + 900), refresh_token: 'rt-1' } }), { headers: { 'content-type': 'application/json' } })
  const out = await refreshQwenCredentials({
    id: sk, creds: { token: oldToken, cookie: 'refresh_token=rt-0', baseUrl: 'http://127.0.0.1:9', spa_version: '1', bx_umidtoken: 'u', bx_ua: '' },
    fetchFn: stubFetch, persist: async () => { throw new Error('vault down') }, now: () => Date.now(), saveRetryDelaysMs: [],
  })
  assert.equal(out.ok, true)
  assert.equal(qwenRefreshStatus(sk).needsSave, true)

  const realFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({ success: true, data: { id: 'chat-1' } }), { headers: { 'content-type': 'application/json' } })
  try {
    await handlers.get('router.webchat.auth.paste')({ provider: 'qwen-web', secretKey: sk, json: { token: jwt(exp + 900), cookie: 'refresh_token=rt-new' } })
  } finally { globalThis.fetch = realFetch }
  assert.ok(secrets.has(sk))
  assert.equal(qwenRefreshStatus(sk).needsSave, false)
})

test('the capture handler clears the refresh state right after storing the login', () => {
  // Capture needs a live CDP browser session, so its wiring is checked in source.
  const src = readFileSync(new URL('../worker/main.mjs', import.meta.url), 'utf8')
  assert.match(src, /await orca\.secrets\.set\(sk, JSON\.stringify\(auth\)\)\s*\n\s*resetQwenRefreshState\(sk\)/)
})
