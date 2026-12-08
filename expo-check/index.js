// signet-license/expo on a device, run by .github/workflows/expo-android.yml: a release build,
// so real Hermes, expo-crypto and expo-secure-store (the Android Keystore), with the SDK
// installed from the zip the server hands out (./signet-license). Opened as
// signetcheck://run/<console token>/<license id> for scripts/sdk_e2e_server.py, which the
// emulator reaches at 127.0.0.1:5191 through adb reverse. Runs the kit's test vectors, then the
// end-to-end flow of ../test/e2e.test.mjs, and logs "SIGNET-CHECK PASS" or
// "SIGNET-CHECK FAIL <why>" for the workflow to wait on.
import * as Crypto from 'expo-crypto'
import * as SecureStore from 'expo-secure-store'
import { registerRootComponent } from 'expo'
import { useEffect, useState } from 'react'
import { Linking, Text } from 'react-native'
import { LicenseClient, LicenseError, decideValidate, memoryStorage, verifyToken } from 'signet-license'
import { expoSetup } from 'signet-license/expo'

const SERVER = 'http://127.0.0.1:5191'
const BASE = `${SERVER}/t/demo`
const REASON = {
  expired: 'expired', 'wrong-product': 'product', 'wrong-instance': 'instance',
  'tampered-claims': 'signature', 'tampered-signature': 'signature', 'wrong-key': 'signature',
  'alg-none': 'algorithm', 'alg-hs256': 'algorithm', malformed: 'malformed',
}

const ok = (cond, what) => { if (!cond) throw new Error(what) }
const eq = (got, want, what) => ok(JSON.stringify(got) === JSON.stringify(want), `${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`)
async function refused(promise, status, words = '') {
  let e
  try { await promise } catch (x) { e = x }
  ok(e instanceof LicenseError && e.status === status && e.detail.includes(words), `refused with ${status} "${words}": got ${e}`)
}
async function get(url) {
  const r = await fetch(url)
  ok(r.ok, `${url}: ${r.status}`)
  return r
}

async function check(consoleToken, licenseId) {
  const setup = await expoSetup({ Crypto, SecureStore, label: 'Test phone' })
  eq((await expoSetup({ Crypto, SecureStore })).instance.id, setup.instance.id, 'the same install ID on the next start')
  const { instance: machine, verifySignature } = setup

  // The kit's test vectors, through the built-in Ed25519 with expo-crypto's SHA-512.
  const V = await (await get(`${BASE}/kit/test-vectors.json`)).json()
  const opts = { publicKey: V.public_key.hex, product: V.expect.product, instance: V.expect.instance, verifySignature }
  for (const c of V.tokens) {
    const r = await verifyToken(c.token, opts)
    eq(r.valid, c.valid, `token ${c.name}`)
    if (!c.valid) eq(r.reason, REASON[c.name], `token ${c.name} fails at`)
  }
  ok((await verifyToken(V.tokens.find((c) => c.name === 'in-grace').token, opts)).inGrace, 'in-grace is flagged')
  for (const c of V.validate_responses) {
    eq((await decideValidate(c.status_code, c.body, (t) => verifyToken(t, opts))).action, c.action, `re-check ${c.name}`)
  }

  // The end-to-end flow, with the live license kept in SecureStore.
  const keys = await (await get(`${BASE}/kit/keys.json`)).json()
  const client = (serverUrl, publicKey, instance, storage) =>
    new LicenseClient({ serverUrl, product: 'cli-tool', publicKey, instance, storage, verifySignature })
  const mem = (key) => memoryStorage({ key, token: 'x', checkedAt: 0 })

  const sandbox = `${BASE}/sandbox`
  const sbStore = memoryStorage()
  const sb = client(sandbox, keys.sandbox.hex, machine, sbStore)
  const claims = await sb.activate('TEST-VALID')
  eq(claims.plan, 'pro', 'sandbox plan')
  eq([...claims.entitlements].sort(), ['export', 'pro'], 'sandbox entitlements')
  eq(claims.instance, machine.id, 'sandbox instance')
  eq((await sb.status()).state, 'active', 'sandbox state')
  ok(await sb.hasEntitlement('export'), 'sandbox entitlement export')
  eq(await sb.revalidate(), 'replace', 'sandbox re-check')
  const sandboxToken = sbStore.get().token
  await sb.deactivate()
  eq((await sb.status()).state, 'none', 'sandbox state after deactivate')
  eq((await sb.activate('TEST-LIFETIME')).exp, undefined, 'lifetime has no exp')
  await refused(sb.activate('TEST-SEATS-FULL'), 409, '3 of 3')
  await refused(sb.activate('TEST-EXPIRED'), 403, 'expired')
  await refused(sb.activate('TEST-SERVER-DOWN'), 503, 'having trouble')
  await refused(sb.activate('NOPE'), 404, 'Unknown license key')
  const revoked = client(sandbox, keys.sandbox.hex, machine, mem('TEST-REVOKED'))
  eq(await revoked.revalidate(), 'drop', 'revoked re-check')
  eq((await revoked.status()).state, 'none', 'revoked state')
  const downStore = mem('TEST-SERVER-DOWN')
  eq(await client(sandbox, keys.sandbox.hex, machine, downStore).revalidate(), 'keep', 'server down re-check')
  eq(downStore.get().key, 'TEST-SERVER-DOWN', 'kept while the server is down')

  const live = client(BASE, keys.live.hex, machine, setup.storage)
  eq((await live.activate('DEMO-SDK-0001')).plan, 'pro', 'live plan')
  eq((await live.status()).state, 'active', 'live state')
  eq(JSON.parse(await SecureStore.getItemAsync('signet-license')).key, 'DEMO-SDK-0001', 'stored in SecureStore')
  const swapped = client(BASE, keys.live.hex, machine, memoryStorage({ key: 'K', token: sandboxToken, checkedAt: 0 }))
  eq((await swapped.status()).reason, 'signature', 'a sandbox token never unlocks live')
  eq(await live.revalidate(), 'replace', 'live re-check')
  eq(await live.revalidateIfDue(), 'not-due', 'live re-check not due')

  const u = await live.checkForUpdate('1.0.0')
  eq(u.latest, '1.2.0', 'update offered')
  ok(u.download_url.startsWith(`${BASE}/v1/download/`), 'download URL')
  eq(await (await get(u.download_url)).text(), 'zip bytes 1.2.0', 'download')
  const w = await live.checkForUpdate('1.0.0', { target: 'windows-x86_64' })
  eq(w.signature, 'sig-abc', 'platform build signature')
  eq(await (await get(w.download_url)).text(), 'msi bytes 1.2.0', 'platform build download')
  eq(await live.checkForUpdate('1.2.0'), null, 'up to date')

  const other = client(BASE, keys.live.hex, { type: 'machine', id: 'a'.repeat(64) }, memoryStorage())
  const third = client(BASE, keys.live.hex, { type: 'machine', id: 'b'.repeat(64) }, memoryStorage())
  await other.activate('DEMO-SDK-0001')
  await refused(third.activate('DEMO-SDK-0001'), 409)
  await other.deactivate()
  eq((await third.activate('DEMO-SDK-0001')).plan, 'pro', 'freeing a seat lets another machine in')

  const revoke = await fetch(`${SERVER}/admin/api/licenses/${licenseId}/revoke`,
    { method: 'POST', headers: { Authorization: `Bearer ${consoleToken}` } })
  eq(revoke.status, 200, 'revoked in the console')
  eq(await live.revalidate(), 'drop', 'live re-check after revoke')
  eq((await live.status()).state, 'none', 'live state after revoke')
  eq(await SecureStore.getItemAsync('signet-license'), null, 'and SecureStore is cleared')
  await refused(live.activate('DEMO-SDK-0001'), 403, 'revoked')
}

function App() {
  const [line, setLine] = useState('Running')
  useEffect(() => {
    Linking.getInitialURL()
      .then((url) => {
        const m = /run\/([^/]+)\/(\d+)/.exec(url ?? '')
        if (!m) throw new Error('open as signetcheck://run/<console token>/<license id>')
        return check(m[1], Number(m[2]))
      })
      .then(() => 'SIGNET-CHECK PASS', (e) => {
        console.log(String(e?.stack ?? e))
        return `SIGNET-CHECK FAIL ${e?.message ?? e}`
      })
      .then((l) => { console.log(l); setLine(l) })
  }, [])
  return <Text style={{ margin: 40 }}>{line}</Text>
}

registerRootComponent(App)
