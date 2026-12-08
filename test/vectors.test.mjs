// Every case in the kit's test vectors (testdata/test-vectors.json), as the
// spec requires of any client.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { decideValidate, verifyToken } from '../dist/index.js'

const V = JSON.parse(readFileSync(new URL('../testdata/test-vectors.json', import.meta.url), 'utf8'))
const opts = { publicKey: V.public_key.hex, product: V.expect.product, instance: V.expect.instance }

// Which step must reject each invalid case.
const REASON = {
  expired: 'expired', 'wrong-product': 'product', 'wrong-instance': 'instance',
  'tampered-claims': 'signature', 'tampered-signature': 'signature', 'wrong-key': 'signature',
  'alg-none': 'algorithm', 'alg-hs256': 'algorithm', malformed: 'malformed',
}

for (const c of V.tokens) {
  test(`token: ${c.name}`, async () => {
    const r = await verifyToken(c.token, opts)
    assert.equal(r.valid, c.valid, c.note)
    if (!c.valid) assert.equal(r.reason, REASON[c.name], `${c.name} must fail at the ${REASON[c.name]} step`)
  })
}

test('token: in-grace is valid and flagged', async () => {
  const r = await verifyToken(V.tokens.find((c) => c.name === 'in-grace').token, opts)
  assert.ok(r.valid && r.inGrace)
})

for (const c of V.validate_responses) {
  test(`re-check: ${c.name} -> ${c.action}`, async () => {
    const { action } = await decideValidate(c.status_code, c.body, (t) => verifyToken(t, opts))
    assert.equal(action, c.action)
  })
}
