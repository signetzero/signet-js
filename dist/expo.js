import { ed25519Verifier } from './ed25519.js';
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
/** The instance, storage and signature check for LicenseClient. */
export async function expoSetup(o) {
    const { Crypto, SecureStore } = o;
    const name = o.name ?? 'signet';
    // Readable after the first unlock (background re-checks), never synced or restored to
    // another device: the token belongs to this one.
    const opts = { keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY };
    const digest = async (alg, data) => new Uint8Array(await Crypto.digest(alg, data));
    // An unreadable item (Android restored it without its Keystore key) counts as none.
    let seed = o.seed ?? (await SecureStore.getItemAsync(`${name}-install-id`, opts).catch(() => null)) ?? '';
    if (!seed) {
        seed = hex(Crypto.getRandomBytes(16));
        await SecureStore.setItemAsync(`${name}-install-id`, seed, opts);
    }
    // The seed's UTF-8 bytes, as the other SDKs hash it (by hand: Hermes may lack TextEncoder).
    const bytes = (encodeURIComponent(seed).match(/%..|./g) ?? []).map((c) => c.length === 3 ? parseInt(c.slice(1), 16) : c.charCodeAt(0));
    const id = hex(await digest(Crypto.CryptoDigestAlgorithm.SHA256, Uint8Array.from(bytes)));
    const key = `${name}-license`;
    const storage = {
        async get() {
            try {
                return JSON.parse((await SecureStore.getItemAsync(key, opts)) ?? 'null');
            }
            catch {
                return null;
            }
        },
        set: (v) => SecureStore.setItemAsync(key, JSON.stringify(v), opts),
        clear: () => SecureStore.deleteItemAsync(key, opts),
    };
    // status() checks the stored token each time: remember the last answer, since this
    // check is slower than a native one.
    const check = ed25519Verifier((data) => digest(Crypto.CryptoDigestAlgorithm.SHA512, data));
    let last = { k: '', ok: false };
    const verifySignature = async (sig, msg, pub) => {
        const k = `${hex(sig)}.${hex(pub)}.${hex(msg)}`;
        if (k !== last.k)
            last = { k, ok: await check(sig, msg, pub) };
        return last.ok;
    };
    return { instance: { type: 'machine', id, ...(o.label ? { label: o.label } : {}) }, storage, verifySignature };
}
