import type { Instance, Storage } from './client.js';
import { type VerifySignature } from './ed25519.js';
/** The parts of expo-crypto used here. */
export type ExpoCrypto = {
    CryptoDigestAlgorithm: {
        SHA256: string;
        SHA512: string;
    };
    digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer>;
    getRandomBytes(byteCount: number): Uint8Array;
};
/** The parts of expo-secure-store used here. */
export type ExpoSecureStore = {
    getItemAsync(key: string, options?: object): Promise<string | null>;
    setItemAsync(key: string, value: string, options?: object): Promise<void>;
    deleteItemAsync(key: string, options?: object): Promise<void>;
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: number;
};
export type ExpoSetupOptions = {
    Crypto: ExpoCrypto;
    SecureStore: ExpoSecureStore;
    /** Free text shown to the seller, such as "Office tablet". */
    label?: string;
    /** A stable ID to build the instance from instead of a stored random one. On Android,
        `Application.getAndroidId()` (expo-application) survives a reinstall; it is sent
        only as its SHA-256. */
    seed?: string;
    /** Prefix for the secure storage keys, if one app keeps several licenses. */
    name?: string;
};
/** The instance, storage and signature check for LicenseClient. */
export declare function expoSetup(o: ExpoSetupOptions): Promise<{
    instance: Instance;
    storage: Storage;
    verifySignature: VerifySignature;
}>;
