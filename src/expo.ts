/* Expo and React Native. Keeps the license and the install ID in the device's secure
   storage (the iOS Keychain, the Android Keystore) and checks signatures without
   WebCrypto, which React Native's Hermes engine doesn't have. Your app passes in its own
   expo-crypto and expo-secure-store, so this package depends on neither:

     import * as Crypto from 'expo-crypto'
     import * as SecureStore from 'expo-secure-store'
     const license = new LicenseClient({ serverUrl, product, publicKey,
       ...(await expoSetup({ Crypto, SecureStore })) })
*/
import type { Instance, Storage, Stored } from './client.js'
import { ed25519Verifier, type VerifySignature } from './ed25519.js'

/** The parts of expo-crypto used here. */
export type ExpoCrypto = {
  CryptoDigestAlgorithm: { SHA256: string; SHA512: string }
  digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer>
  getRandomBytes(byteCount: number): Uint8Array
}

/** The parts of expo-secure-store used here. */
export type ExpoSecureStore = {
  getItemAsync(key: string, options?: object): Promise<string | null>
  setItemAsync(key: string, value: string, options?: object): Promise<void>
  deleteItemAsync(key: string, options?: object): Promise<void>
  AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: number
}

export type ExpoSetupOptions = {
  Crypto: ExpoCrypto
  SecureStore: ExpoSecureStore
  /** Free text shown to the seller, such as "Office tablet". */
  label?: string
  /** A stable ID to build the instance from instead of a stored random one. On Android,
      `Application.getAndroidId()` (expo-application) survives a reinstall; it is sent
      only as its SHA-256. */
  seed?: string
  /** Prefix for the secure storage keys, if one app keeps several licenses. */
  name?: string
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')

/** The instance, storage and signature check for LicenseClient. */
export async function expoSetup(o: ExpoSetupOptions): Promise<{
  instance: Instance; storage: Storage; verifySignature: VerifySignature
}> {
  const { Crypto, SecureStore } = o
  const name = o.name ?? 'signet'
  // Readable after the first unlock (background re-checks), never synced or restored to
  // another device: the token belongs to this one.
  const opts = { keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY }
  const digest = async (alg: string, data: Uint8Array) => new Uint8Array(await Crypto.digest(alg, data))

  // An unreadable item (Android restored it without its Keystore key) counts as none.
  let seed = o.seed ?? (await SecureStore.getItemAsync(`${name}-install-id`, opts).catch(() => null)) ?? ''
  if (!seed) {
    seed = hex(Crypto.getRandomBytes(16))
    await SecureStore.setItemAsync(`${name}-install-id`, seed, opts)
  }
  // The seed's UTF-8 bytes, as the other SDKs hash it (by hand: Hermes may lack TextEncoder).
  const bytes = (encodeURIComponent(seed).match(/%..|./g) ?? []).map((c) => c.length === 3 ? parseInt(c.slice(1), 16) : c.charCodeAt(0))
  const id = hex(await digest(Crypto.CryptoDigestAlgorithm.SHA256, Uint8Array.from(bytes)))

  const key = `${name}-license`
  const storage: Storage = {
    async get() {
      try { return JSON.parse((await SecureStore.getItemAsync(key, opts)) ?? 'null') as Stored | null } catch { return null }
    },
    set: (v) => SecureStore.setItemAsync(key, JSON.stringify(v), opts),
    clear: () => SecureStore.deleteItemAsync(key, opts),
  }

  // status() checks the stored token each time: remember the last answer, since this
  // check is slower than a native one.
  const check = ed25519Verifier((data) => digest(Crypto.CryptoDigestAlgorithm.SHA512, data))
  let last = { k: '', ok: false }
  const verifySignature: VerifySignature = async (sig, msg, pub) => {
    const k = `${hex(sig)}.${hex(pub)}.${hex(msg)}`
    if (k !== last.k) last = { k, ok: await check(sig, msg, pub) }
    return last.ok
  }

  return { instance: { type: 'machine', id, ...(o.label ? { label: o.label } : {}) }, storage, verifySignature }
}
