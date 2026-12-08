/* License tokens: compact JWS (EdDSA / Ed25519), verified exactly as spec.md
   "Verifying, in this order" says. Uses the platform's WebCrypto, so it runs
   unchanged in Node 20+, Electron, Deno, Bun and current browsers, with no
   dependencies. Where WebCrypto has no Ed25519 (React Native), pass
   `verifySignature` (signet-license/expo gives one). */
const subtle = () => {
    const s = globalThis.crypto?.subtle;
    if (!s)
        throw new Error('WebCrypto is not available: use Node 20+ or a current browser');
    return s;
};
export function hexToBytes(hex) {
    if (!/^(?:[0-9a-f]{2})*$/i.test(hex))
        throw new Error('Not a hex string');
    return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
}
// Decoded by hand, not with atob: React Native's engine may lack it.
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function b64urlToBytes(s) {
    if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1)
        throw new Error('Not base64url');
    const out = [];
    let acc = 0;
    let bits = 0;
    for (const c of s) {
        acc = ((acc << 6) | B64URL.indexOf(c)) & 0xffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push((acc >> bits) & 0xff);
        }
    }
    return Uint8Array.from(out);
}
// TextDecoder where there is one; React Native's engine may lack it. Invalid UTF-8 throws.
const utf8 = (b) => typeof TextDecoder === 'function'
    ? new TextDecoder('utf-8', { fatal: true }).decode(b)
    : decodeURIComponent(Array.from(b, (x) => '%' + x.toString(16).padStart(2, '0')).join(''));
const decodeJson = (part) => JSON.parse(utf8(b64urlToBytes(part)));
/** A base64url string's bytes (the signing input is ASCII by construction). */
const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
function rawKey(publicKey) {
    const raw = typeof publicKey === 'string' ? hexToBytes(publicKey) : publicKey;
    if (raw.length !== 32)
        throw new Error('An Ed25519 public key is 32 bytes (64 hex characters)');
    return raw;
}
const keys = new Map();
function importKey(publicKey) {
    const raw = rawKey(publicKey);
    const id = Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
    let k = keys.get(id);
    if (!k) {
        k = subtle().importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
        keys.set(id, k);
    }
    return k;
}
export async function verifyToken(token, opts) {
    const fail = (reason) => ({ valid: false, reason });
    // 1. Three parts, or reject.
    const parts = typeof token === 'string' ? token.split('.') : [];
    if (parts.length !== 3)
        return fail('malformed');
    const [head, body, sig] = parts;
    // 2. Only EdDSA, never "none" or HMAC (the algorithm-confusion attack).
    let header;
    try {
        header = decodeJson(head);
    }
    catch {
        return fail('malformed');
    }
    if (!header || header.alg !== 'EdDSA')
        return fail('algorithm');
    // 3. The signature over the bytes as received, never re-encoded JSON.
    let ok = false;
    try {
        const signed = ascii(`${head}.${body}`);
        ok = opts.verifySignature
            ? await opts.verifySignature(b64urlToBytes(sig), signed, rawKey(opts.publicKey))
            : await subtle().verify('Ed25519', await importKey(opts.publicKey), b64urlToBytes(sig), signed);
    }
    catch {
        ok = false;
    }
    if (!ok)
        return fail('signature');
    let claims;
    try {
        claims = decodeJson(body);
    }
    catch {
        return fail('malformed');
    }
    if (!claims || typeof claims !== 'object')
        return fail('malformed');
    // 4. exp absent = lifetime; exp passed = the license is over.
    const now = opts.now ?? Math.floor(Date.now() / 1000);
    if (typeof claims.exp === 'number' && now >= claims.exp)
        return fail('expired');
    // 5. Signed for this product and this machine or site.
    if (claims.product !== opts.product)
        return fail('product');
    if (claims.instance !== opts.instance)
        return fail('instance');
    return { valid: true, claims, inGrace: claims.expires_at != null && now > claims.expires_at };
}
/** SHA-256 hex of a stored random install ID: the `machine` instance ID the spec asks for. */
export async function instanceId(seed) {
    const d = await subtle().digest('SHA-256', new TextEncoder().encode(seed));
    return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('');
}
