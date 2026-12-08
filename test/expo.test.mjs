// signet-license/expo, run the way React Native's Hermes engine would: no WebCrypto,
// TextDecoder, TextEncoder, atob, URL, URLSearchParams or AbortSignal.timeout. expo-crypto
// and expo-secure-store are stood in for by Node's hashes and a Map.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { LicenseClient, LicenseError, decideValidate, instanceId, verifyToken } from '../dist/index.js'
import { ed25519Verifier } from '../dist/ed25519.js'
import { expoSetup } from '../dist/expo.js'

const V = JSON.parse(readFileSync(new URL('../testdata/test-vectors.json', import.meta.url), 'utf8'))
const token = (name) => V.tokens.find((c) => c.name === name).token
const REASON = {
  expired: 'expired', 'wrong-product': 'product', 'wrong-instance': 'instance',
  'tampered-claims': 'signature', 'tampered-signature': 'signature', 'wrong-key': 'signature',
  'alg-none': 'algorithm', 'alg-hs256': 'algorithm', malformed: 'malformed',
}

const GONE = ['crypto', 'TextDecoder', 'TextEncoder', 'atob', 'btoa', 'URL', 'URLSearchParams']
async function likeHermes(fn, keep = []) {
  const saved = {}
  for (const k of GONE.filter((g) => !keep.includes(g))) {
    saved[k] = Object.getOwnPropertyDescriptor(globalThis, k)
    Object.defineProperty(globalThis, k, { value: undefined, configurable: true, writable: true })
  }
  const timeout = Object.getOwnPropertyDescriptor(AbortSignal, 'timeout')
  Object.defineProperty(AbortSignal, 'timeout', { value: undefined, configurable: true, writable: true })
  try {
    return await fn()
  } finally {
    for (const [k, d] of Object.entries(saved)) {
      if (d) Object.defineProperty(globalThis, k, d)
      else delete globalThis[k]
    }
    Object.defineProperty(AbortSignal, 'timeout', timeout)
  }
}

const Crypto = {
  CryptoDigestAlgorithm: { SHA256: 'SHA-256', SHA512: 'SHA-512' },
  async digest(alg, data) {
    const b = createHash(alg.replace('-', '').toLowerCase()).update(data).digest()
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.length)
  },
  getRandomBytes: (n) => new Uint8Array(randomBytes(n)),
}

function secureStore() {
  const items = new Map()
  const options = []
  const ok = (k, o) => {
    options.push(o)
    if (!/^[\w.-]+$/.test(k)) throw new Error(`Invalid key ${k}`) // expo-secure-store's rule
  }
  return {
    items, options, AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 6,
    getItemAsync: async (k, o) => { ok(k, o); return items.get(k) ?? null },
    setItemAsync: async (k, v, o) => { ok(k, o); items.set(k, v) },
    deleteItemAsync: async (k, o) => { ok(k, o); items.delete(k) },
  }
}

const sha512 = async (d) => new Uint8Array(await Crypto.digest('SHA-512', d))

test('every kit vector through the built-in check, with no WebCrypto', async () => {
  const { verifySignature } = await expoSetup({ Crypto, SecureStore: secureStore() })
  const opts = { publicKey: V.public_key.hex, product: V.expect.product, instance: V.expect.instance, verifySignature }
  await likeHermes(async () => {
    for (const c of V.tokens) {
      const r = await verifyToken(c.token, opts)
      assert.equal(r.valid, c.valid, c.name)
      if (!c.valid) assert.equal(r.reason, REASON[c.name], c.name)
    }
    for (const c of V.validate_responses) {
      const { action } = await decideValidate(c.status_code, c.body, (t) => verifyToken(t, opts))
      assert.equal(action, c.action, c.name)
    }
  })
})

test('the built-in check agrees with Node on random keys, and refuses a malleable S', async () => {
  const check = ed25519Verifier(sha512)
  const Q = (1n << 252n) + 27742317777372353535851937790883648493n
  for (let i = 0; i < 40; i++) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const pub = new Uint8Array(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url'))
    const msg = new Uint8Array(randomBytes(i * 7))
    const sig = new Uint8Array(sign(null, msg, privateKey))
    assert.ok(await check(sig, msg, pub), `valid ${i}`)
    const bad = sig.slice()
    bad[i % 64] ^= 1 << (i % 8)
    assert.ok(!(await check(bad, msg, pub)), `altered signature ${i}`)
    if (msg.length) {
      const other = msg.slice()
      other[0] ^= 1
      assert.ok(!(await check(sig, other, pub)), `altered message ${i}`)
    }
    // S + Q verifies on a lax implementation; the spec says refuse it.
    let s = sig.subarray(32).reduceRight((n, x) => (n << 8n) | BigInt(x), 0n) + Q
    const mall = sig.slice()
    for (let j = 32; j < 64; j++, s >>= 8n) mall[j] = Number(s & 0xffn)
    assert.ok(!(await check(mall, msg, pub)), `malleable S ${i}`)
  }
  assert.ok(!(await check(new Uint8Array(63), new Uint8Array(), new Uint8Array(32))), 'short signature')
})

test('expoSetup keeps the install ID and the license in secure storage', async () => {
  const store = secureStore()
  const a = await expoSetup({ Crypto, SecureStore: store, label: 'Test phone' })
  assert.match(a.instance.id, /^[0-9a-f]{64}$/)
  assert.equal(a.instance.label, 'Test phone')
  assert.equal(a.instance.id, await instanceId(store.items.get('signet-install-id')), 'SHA-256 of the stored seed, as the other SDKs')
  assert.equal((await expoSetup({ Crypto, SecureStore: store })).instance.id, a.instance.id, 'the same on the next launch')
  assert.notEqual((await expoSetup({ Crypto, SecureStore: secureStore() })).instance.id, a.instance.id)
  assert.equal((await expoSetup({ Crypto, SecureStore: secureStore(), seed: 'ünï-1' })).instance.id, await instanceId('ünï-1'),
    'a given seed hashes as UTF-8, like the other SDKs')
  assert.ok(store.options.every((o) => o.keychainAccessible === 6), 'every call: after first unlock, this device only')

  assert.equal(await a.storage.get(), null)
  const s = { key: 'K', token: 'T', checkedAt: 1, triedAt: 2 }
  await a.storage.set(s)
  assert.deepEqual(await a.storage.get(), s)
  store.items.set('signet-license', '{not json')
  assert.equal(await a.storage.get(), null, 'damaged reads as no license')
  await a.storage.clear()
  await a.storage.clear()
  assert.equal(await a.storage.get(), null)
  const other = await expoSetup({ Crypto, SecureStore: store, name: 'second-app' })
  await other.storage.set(s)
  assert.ok(store.items.has('second-app-license') && store.items.has('second-app-install-id'))
})

test('the client runs with no WebCrypto, TextDecoder, atob, URL or AbortSignal.timeout', async () => {
  const store = secureStore()
  const { storage, verifySignature } = await expoSetup({ Crypto, SecureStore: store })
  const calls = []
  const routes = {
    '/v1/activate': [200, { status: 'ok', token: token('valid') }],
    '/v1/update': [200, { latest: '2.0.0', download_url: '/v1/download/x?t=1' }],
    '/v1/validate': [200, { status: 'revoked' }],
  }
  const fetch = async (url, init) => {
    const path = url.replace(/^https:\/\/api\.example\.com\/t\/acme/, '').split('?')[0]
    calls.push(url)
    if (routes[path] === 'hang') {
      return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))))
    }
    const [status, body] = routes[path] ?? [404, { detail: 'Not Found' }]
    return { status, text: async () => JSON.stringify(body) }
  }
  const client = new LicenseClient({
    serverUrl: 'https://api.example.com/t/acme/', product: V.expect.product, publicKey: V.public_key.hex,
    instance: { type: 'machine', id: V.expect.instance }, storage, verifySignature, fetch, timeoutMs: 50,
  })
  await likeHermes(async () => {
    assert.equal((await client.activate('TEST-VALID')).product, V.expect.product)
    assert.equal(JSON.parse(store.items.get('signet-license')).key, 'TEST-VALID')
    assert.equal((await client.status()).state, 'active')
    assert.ok(await client.hasEntitlement('pro'))
    const u = await client.checkForUpdate('1.0.0', { target: 'android-arm64' })
    assert.equal(u.download_url, 'https://api.example.com/t/acme/v1/download/x?t=1')
    assert.match(calls.at(-1), /\/v1\/update\?product=test-app&version=1\.0\.0&channel=stable&target=android-arm64$/)
    assert.equal(await client.revalidate(), 'drop')
    assert.equal((await client.status()).state, 'none')
    assert.throws(() => new LicenseClient({ ...client.opts, serverUrl: 'http://api.example.com/t/acme' }))
    assert.doesNotThrow(() => new LicenseClient({ ...client.opts, serverUrl: 'http://127.0.0.1:5191/t/demo' }))
    routes['/v1/activate'] = 'hang'
    await assert.rejects(client.activate('K'), (e) => e instanceof LicenseError && e.status === null, 'times out')
  })
})

const E2E = process.env.SIGNET_E2E
test('against a running server, the Expo way', { skip: !(E2E && existsSync(join(E2E, 'ids.json'))) && 'Set SIGNET_E2E' }, async () => {
  const keys = await (await fetch('http://127.0.0.1:5191/t/demo/kit/keys.json')).json()
  const store = secureStore()
  const parts = await expoSetup({ Crypto, SecureStore: store, label: 'Expo test' })
  const sb = new LicenseClient({ serverUrl: 'http://127.0.0.1:5191/t/demo/sandbox', product: 'cli-tool',
    publicKey: keys.sandbox.hex, ...parts })
  // Node's own fetch needs URL and TextEncoder; React Native's has its own.
  await likeHermes(async () => {
    const claims = await sb.activate('TEST-VALID')
    assert.equal(claims.instance, parts.instance.id)
    assert.equal((await sb.status()).state, 'active')
    assert.equal(await sb.revalidate(), 'replace')
    await assert.rejects(sb.activate('TEST-SEATS-FULL'), (e) => e instanceof LicenseError && e.status === 409)
    await sb.deactivate()
    assert.equal((await sb.status()).state, 'none')
    assert.equal(store.items.has('signet-license'), false)
  }, ['URL', 'URLSearchParams', 'TextEncoder', 'TextDecoder'])
})
