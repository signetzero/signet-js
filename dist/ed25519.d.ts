/** Whether `sig` is a valid Ed25519 signature of `msg` by the 32-byte public `key`. */
export type VerifySignature = (sig: Uint8Array, msg: Uint8Array, key: Uint8Array) => Promise<boolean>;
/** A signature check from a SHA-512 function. */
export declare function ed25519Verifier(sha512: (data: Uint8Array) => Promise<Uint8Array>): VerifySignature;
