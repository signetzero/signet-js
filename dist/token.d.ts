import type { VerifySignature } from './ed25519.js';
export type Claims = {
    key: string;
    product: string;
    instance: string;
    plan: string;
    entitlements: string[];
    /** When the license expires, for display. null = lifetime. */
    expires_at: number | null;
    /** When it stops working: expires_at plus grace. Absent for lifetime licenses. */
    exp?: number;
    iat: number;
};
export type VerifyFailure = 'malformed' | 'algorithm' | 'signature' | 'expired' | 'product' | 'instance';
export type VerifyResult = {
    valid: true;
    claims: Claims; /** past expires_at but before exp: show a renewal notice */
    inGrace: boolean;
} | {
    valid: false;
    reason: VerifyFailure;
};
export type VerifyOptions = {
    /** The embedded public key: 64 hex characters (raw Ed25519) or the 32 raw bytes. */
    publicKey: string | Uint8Array;
    product: string;
    instance: string;
    /** Unix seconds; defaults to the real clock. */
    now?: number;
    /** The signature check, where WebCrypto has no Ed25519 (React Native). */
    verifySignature?: VerifySignature;
};
export declare function hexToBytes(hex: string): Uint8Array;
export declare function verifyToken(token: string, opts: VerifyOptions): Promise<VerifyResult>;
/** SHA-256 hex of a stored random install ID: the `machine` instance ID the spec asks for. */
export declare function instanceId(seed: string): Promise<string>;
