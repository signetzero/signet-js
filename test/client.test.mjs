// The client against a scripted server: what it stores, keeps and drops.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { LicenseClient, LicenseError, compareVersions, memoryStorage } from '../dist/index.js'

const V = JSON.parse(readFileSync(new URL('../testdata/test-vectors.json', import.meta.url), 'utf8'))
const token = (name) => V.tokens.find((c) => c.name === name).token

/* fetch that answers from a table: path -> [status, body] (body null = network error). */
function server(routes) {
  const calls = []
  const fetch = async (url, init) => {
    const path = new URL(url).pathname.replace(/^\/t\/acme/, '')
    calls.push({ url, path, headers: init.headers, body: init.body ? JSON.parse(init.body) : null })
    const [status, body] = routes[path.split('?')[0]] ?? [404, { detail: 'Not Found' }]
    if (body === null) throw new TypeError('fetch failed')
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status })
  }
  return { fetch, calls }
}

function client(routes, storage = memoryStorage()) {
  const s = server(routes)
  return {
    c: new LicenseClient({
      serverUrl: 'https://api.example.com/t/acme/',
      product: V.expect.product,
      publicKey: V.public_key.hex,
      instance: { type: 'machine', id: V.expect.instance },
      storage,
      fetch: s.fetch,
    }),
    storage, calls: s.calls,
  }
}

test('activate verifies and stores; status and entitlements work offline', async () => {
  const { c, storage, calls } = client({ '/v1/activate': [200, { status: 'ok', token: token('valid') }] })
  const claims = await c.activate(' TEST-VALID ')
  assert.equal(claims.product, 'test-app')
  assert.equal(calls[0].url, 'https://api.example.com/t/acme/v1/activate') // appended, not resolved
  assert.deepEqual(calls[0].body.instance, { type: 'machine', id: 'machine-1' })
  assert.equal((await storage.get()).key, 'TEST-VALID')
  assert.equal((await c.status()).state, 'active')
  assert.ok(await c.hasEntitlement('pro'))
  assert.ok(!(await c.hasEntitlement('agency')))
})

test('activate refusals carry the server sentence and store nothing', async () => {
  const { c, storage } = client({ '/v1/activate': [409, { detail: 'Activation limit reached (3 of 3 seats in use)' }] })
  await assert.rejects(c.activate('TEST-SEATS-FULL'), (e) => e instanceof LicenseError && e.status === 409 && /3 of 3/.test(e.detail))
  assert.equal(await storage.get(), null)
})

test('an unverifiable activation answer stores nothing', async () => {
  const { c, storage } = client({ '/v1/activate': [200, { status: 'ok', token: token('tampered-signature') }] })
  await assert.rejects(c.activate('TEST-VALID'), LicenseError)
  assert.equal(await storage.get(), null)
})

test('status: grace, expired and wrong-instance tokens', async () => {
  const at = (name) => client({}, memoryStorage({ key: 'K', token: token(name), checkedAt: 0 })).c.status()
  assert.equal((await at('in-grace')).state, 'grace')
  assert.equal((await at('expired')).state, 'expired')
  assert.deepEqual(await at('wrong-instance'), { state: 'none', reason: 'instance' })
})

test('revalidate replaces, keeps through outages, drops on a verdict', async () => {
  const stored = () => memoryStorage({ key: 'K', token: token('valid'), checkedAt: 0 })
  let r = client({ '/v1/validate': [200, { status: 'ok', token: token('lifetime') }] }, stored())
  assert.equal(await r.c.revalidate(), 'replace')
  assert.equal((await r.storage.get()).token, token('lifetime'))

  for (const answer of [[503, { detail: 'down' }], [200, '<html>hotel wifi</html>'], [200, null]]) {
    r = client({ '/v1/validate': answer }, stored())
    assert.equal(await r.c.revalidate(), 'keep')
    assert.equal((await r.storage.get()).token, token('valid'))
    assert.ok((await r.storage.get()).triedAt > 0)
  }

  r = client({ '/v1/validate': [200, { status: 'revoked' }] }, stored())
  assert.equal(await r.c.revalidate(), 'drop')
  assert.equal(await r.storage.get(), null)
})

test('revalidateIfDue waits for the interval, and 6 hours after a failure', async () => {
  const t = Math.floor(Date.now() / 1000)
  let r = client({}, memoryStorage({ key: 'K', token: token('valid'), checkedAt: t - 3600 }))
  assert.equal(await r.c.revalidateIfDue(5), 'not-due')
  r = client({}, memoryStorage({ key: 'K', token: token('valid'), checkedAt: t - 6 * 86400, triedAt: t - 60 }))
  assert.equal(await r.c.revalidateIfDue(5), 'not-due')
  r = client({ '/v1/validate': [503, {}] }, memoryStorage({ key: 'K', token: token('valid'), checkedAt: t - 6 * 86400 }))
  assert.equal(await r.c.revalidateIfDue(5), 'keep')
})

test('deactivate clears on 200 or 404, keeps on a network error', async () => {
  const stored = () => memoryStorage({ key: 'K', token: token('valid'), checkedAt: 0 })
  let r = client({ '/v1/deactivate': [404, { detail: 'Instance not activated' }] }, stored())
  await r.c.deactivate()
  assert.equal(await r.storage.get(), null)
  r = client({ '/v1/deactivate': [200, null] }, stored())
  await assert.rejects(r.c.deactivate(), LicenseError)
  assert.ok(await r.storage.get())
})

test('checkForUpdate: newer only, download URL on the account path', async () => {
  const stored = () => memoryStorage({ key: 'K', token: token('valid'), checkedAt: 0 })
  const answer = { latest: '1.10.0', changelog: null, download_url: '/v1/download/3?lic=1&exp=9&sig=x' }
  let r = client({ '/v1/update': [200, answer] }, stored())
  const u = await r.c.checkForUpdate('1.9.2')
  assert.equal(u.download_url, 'https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x')
  assert.doesNotMatch(r.calls[0].url, /license_key/)
  assert.equal(r.calls[0].headers['X-License-Key'], 'K')
  assert.equal(await r.c.checkForUpdate('1.10.0'), null)
  r = client({ '/v1/update': [404, { detail: 'No releases' }] }, stored())
  assert.equal(await r.c.checkForUpdate('1.0.0'), null)
  r = client({ '/v1/update': [403, { detail: 'License expired' }] }, stored())
  await assert.rejects(r.c.checkForUpdate('1.0.0'), (e) => e.detail === 'License expired')
  // A platform build: the target is asked for, the signature comes back.
  r = client({ '/v1/update': [200, { ...answer, signature: 'sig-win' }] }, stored())
  assert.equal((await r.c.checkForUpdate('1.0.0', { target: 'windows-x86_64' })).signature, 'sig-win')
  assert.match(r.calls[0].url, /target=windows-x86_64/)
})

test('plain http only for localhost', () => {
  const base = { product: 'p', publicKey: V.public_key.hex, instance: { type: 'machine', id: 'm' }, storage: memoryStorage() }
  assert.throws(() => new LicenseClient({ ...base, serverUrl: 'http://api.example.com/t/acme' }))
  assert.doesNotThrow(() => new LicenseClient({ ...base, serverUrl: 'http://127.0.0.1:5180/t/demo/sandbox' }))
})

test('compareVersions', () => {
  assert.equal(compareVersions('1.10.0', '1.9.2'), 1)
  assert.equal(compareVersions('2.0', '2.0.0'), 0)
  assert.equal(compareVersions('1.2.3', '1.3'), -1)
})
