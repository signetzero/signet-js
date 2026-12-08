// The SDK against a running server (scripts/sdk_e2e_server.py), through the platform's
// fetch: the sandbox test keys, then a live license through update, download and
// revocation. Skipped unless SIGNET_E2E names that server's data folder.
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { LicenseClient, LicenseError, memoryStorage } from '../dist/index.js'
import { fileStorage, machineInstance } from '../dist/node.js'

const E2E = process.env.SIGNET_E2E
const BASE = 'http://127.0.0.1:5191/t/demo'

test('against a running server', { skip: !E2E && 'Set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py' }, async () => {
  const ids = JSON.parse(readFileSync(join(E2E, 'ids.json'), 'utf8'))
  const keys = await (await fetch(`${BASE}/kit/keys.json`)).json()
  const machine = await machineInstance(join(E2E, 'js-client', 'install-id'), 'Test laptop')
  const client = (serverUrl, publicKey, instance, storage) =>
    new LicenseClient({ serverUrl, product: 'cli-tool', publicKey, instance, storage })
  const mem = (key) => memoryStorage({ key, token: 'x', checkedAt: 0 })
  const refused = (promise, status, words = '') =>
    assert.rejects(promise, (e) => e instanceof LicenseError && e.status === status && e.detail.includes(words))
  const bytes = async (url) => Buffer.from(await (await fetch(url)).arrayBuffer()).toString()

  // sandbox
  const sandbox = `${BASE}/sandbox`
  const sbStore = memoryStorage()
  const sb = client(sandbox, keys.sandbox.hex, machine, sbStore)
  const claims = await sb.activate('TEST-VALID')
  assert.equal(claims.plan, 'pro')
  assert.deepEqual([...claims.entitlements].sort(), ['export', 'pro'])
  assert.equal(claims.instance, machine.id)
  assert.equal((await sb.status()).state, 'active')
  assert.ok(await sb.hasEntitlement('export'))
  assert.equal(await sb.revalidate(), 'replace')
  const sandboxToken = sbStore.get().token
  await sb.deactivate()
  assert.equal((await sb.status()).state, 'none')
  assert.equal((await sb.activate('TEST-LIFETIME')).exp, undefined)
  await refused(sb.activate('TEST-SEATS-FULL'), 409, '3 of 3')
  await refused(sb.activate('TEST-EXPIRED'), 403, 'expired')
  await refused(sb.activate('TEST-SERVER-DOWN'), 503, 'having trouble')
  await refused(sb.activate('NOPE'), 404, 'Unknown license key')
  const revoked = client(sandbox, keys.sandbox.hex, machine, mem('TEST-REVOKED'))
  assert.equal(await revoked.revalidate(), 'drop')
  assert.equal((await revoked.status()).state, 'none')
  const downStore = mem('TEST-SERVER-DOWN')
  assert.equal(await client(sandbox, keys.sandbox.hex, machine, downStore).revalidate(), 'keep')
  assert.equal(downStore.get().key, 'TEST-SERVER-DOWN')
  assert.notEqual(keys.sandbox.hex, keys.live.hex)

  // live
  const file = join(E2E, 'js-client', 'license.json')
  const live = client(BASE, keys.live.hex, machine, fileStorage(file))
  assert.equal((await live.activate('DEMO-SDK-0001')).plan, 'pro')
  assert.equal((await live.status()).state, 'active')
  const swapped = client(BASE, keys.live.hex, machine, memoryStorage({ key: 'K', token: sandboxToken, checkedAt: 0 }))
  assert.equal((await swapped.status()).reason, 'signature', 'a sandbox token never unlocks live')
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).key, 'DEMO-SDK-0001')
  assert.equal(await live.revalidate(), 'replace')
  assert.equal(await live.revalidateIfDue(), 'not-due')

  const u = await live.checkForUpdate('1.0.0')
  assert.equal(u.latest, '1.2.0')
  assert.ok(u.download_url.startsWith(`${BASE}/v1/download/`))
  assert.equal(await bytes(u.download_url), 'zip bytes 1.2.0')
  const w = await live.checkForUpdate('1.0.0', { target: 'windows-x86_64' })
  assert.equal(w.signature, 'sig-abc')
  assert.equal(await bytes(w.download_url), 'msi bytes 1.2.0')
  assert.equal(await live.checkForUpdate('1.2.0'), null)

  const other = client(BASE, keys.live.hex, { type: 'machine', id: 'a'.repeat(64) }, memoryStorage())
  const third = client(BASE, keys.live.hex, { type: 'machine', id: 'b'.repeat(64) }, memoryStorage())
  await other.activate('DEMO-SDK-0001')
  await refused(third.activate('DEMO-SDK-0001'), 409)
  await other.deactivate()
  assert.equal((await third.activate('DEMO-SDK-0001')).plan, 'pro', 'freeing a seat lets another machine in')

  const revoke = await fetch(`http://127.0.0.1:5191/admin/api/licenses/${ids.license_id}/revoke`,
    { method: 'POST', headers: { Authorization: `Bearer ${ids.console_token}` } })
  assert.equal(revoke.status, 200)
  assert.equal(await live.revalidate(), 'drop')
  assert.equal((await live.status()).state, 'none')
  assert.ok(!existsSync(file))
  await refused(live.activate('DEMO-SDK-0001'), 403, 'revoked')
})
