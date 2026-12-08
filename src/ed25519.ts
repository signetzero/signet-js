/* Ed25519 signature checks written to RFC 8032 (section 6, verification only), for
   runtimes without WebCrypto's Ed25519, such as React Native's Hermes. Only public data
   passes through it, so plain BigInt arithmetic is fine. The hash comes from the caller
   (expo-crypto in an Expo app). The same check as the Python and .NET SDKs. */

/** Whether `sig` is a valid Ed25519 signature of `msg` by the 32-byte public `key`. */
export type VerifySignature = (sig: Uint8Array, msg: Uint8Array, key: Uint8Array) => Promise<boolean>

const P = (1n << 255n) - 19n
const Q = (1n << 252n) + 27742317777372353535851937790883648493n

const mod = (a: bigint) => ((a % P) + P) % P

function pow(b: bigint, e: bigint): bigint {
  let r = 1n
  b = mod(b)
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P
    b = (b * b) % P
    e >>= 1n
  }
  return r
}

const D = mod(-121665n * pow(121666n, P - 2n))
const SQRT_M1 = pow(2n, (P - 1n) / 4n)

type Point = readonly [bigint, bigint, bigint, bigint] // extended coordinates X, Y, Z, T

function add(a: Point, b: Point): Point {
  const x = mod((a[1] - a[0]) * (b[1] - b[0]))
  const y = mod((a[1] + a[0]) * (b[1] + b[0]))
  const c = mod(2n * a[3] * b[3] * D)
  const d = mod(2n * a[2] * b[2])
  const [e, f, g, h] = [y - x, d - c, d + c, y + x]
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)]
}

function mul(s: bigint, pt: Point): Point {
  let out: Point = [0n, 1n, 1n, 0n]
  while (s > 0n) {
    if (s & 1n) out = add(out, pt)
    pt = add(pt, pt)
    s >>= 1n
  }
  return out
}

function xFrom(y: bigint, sign: bigint): bigint | null {
  if (y >= P) return null // a non-canonical encoding
  const x2 = mod((y * y - 1n) * pow(D * y * y + 1n, P - 2n))
  if (x2 === 0n) return sign ? null : 0n
  let x = pow(x2, (P + 3n) / 8n)
  if (mod(x * x - x2) !== 0n) x = mod(x * SQRT_M1)
  if (mod(x * x - x2) !== 0n) return null
  return (x & 1n) !== sign ? P - x : x
}

const littleEndian = (b: Uint8Array) => b.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n)

function point(b: Uint8Array): Point | null {
  const n = littleEndian(b)
  const y = n & ((1n << 255n) - 1n)
  const x = xFrom(y, n >> 255n)
  return x === null ? null : [x, y, 1n, mod(x * y)]
}

const GY = mod(4n * pow(5n, P - 2n))
const GX = xFrom(GY, 0n) as bigint
const G: Point = [GX, GY, 1n, mod(GX * GY)]

/** A signature check from a SHA-512 function. */
export function ed25519Verifier(sha512: (data: Uint8Array) => Promise<Uint8Array>): VerifySignature {
  return async (sig, msg, key) => {
    if (sig.length !== 64 || key.length !== 32) return false
    const a = point(key)
    const r = point(sig.subarray(0, 32))
    const s = littleEndian(sig.subarray(32))
    if (!a || !r || s >= Q) return false // S must be canonical: no malleable signatures
    const input = new Uint8Array(64 + msg.length)
    input.set(sig.subarray(0, 32))
    input.set(key, 32)
    input.set(msg, 64)
    const h = littleEndian(await sha512(input)) % Q
    const left = mul(s, G)
    const right = add(r, mul(h, a))
    return mod(left[0] * right[2] - right[0] * left[2]) === 0n && mod(left[1] * right[2] - right[1] * left[2]) === 0n
  }
}
