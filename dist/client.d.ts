import type { VerifySignature } from './ed25519.js';
import { type Claims, type VerifyFailure, type VerifyResult } from './token.js';
export type Instance = {
    type: 'machine' | 'domain';
    id: string;
    label?: string;
};
/** What the client keeps between runs. Treat it like a password: never log it. */
export type Stored = {
    key: string;
    token: string;
    /** Unix seconds of the last successful re-check (or activation). */
    checkedAt: number;
    /** Unix seconds of the last re-check attempt, successful or not. */
    triedAt?: number;
};
export interface Storage {
    get(): Stored | null | Promise<Stored | null>;
    set(value: Stored): void | Promise<void>;
    clear(): void | Promise<void>;
}
export type LicenseState = 'active' | 'grace' | 'expired' | 'none';
export type LicenseStatus = {
    state: LicenseState;
    /** Present for active and grace. */
    claims?: Claims;
    /** Why there is no usable license, when one is stored but doesn't verify. */
    reason?: VerifyFailure;
};
export type Action = 'replace' | 'keep' | 'drop';
export type Update = {
    latest: string;
    changelog?: string;
    /** Absolute and short-lived (15 minutes): download right away. */
    download_url: string;
    /** Your own update signature for a platform build: verify it before installing. */
    signature?: string;
    [meta: string]: unknown;
};
/** A refusal from the server. `detail` is a sentence written for the user: show it as is. */
export declare class LicenseError extends Error {
    status: number | null;
    detail: string;
    constructor(status: number | null, detail: string);
}
export type ClientOptions = {
    /** Your account's server URL from the console, e.g. https://api.example.com/t/acme
        (append /sandbox while developing). */
    serverUrl: string;
    product: string;
    /** The live public key, embedded at build time. Never fetched at runtime. */
    publicKey: string | Uint8Array;
    instance: Instance;
    storage: Storage;
    fetch?: typeof fetch;
    timeoutMs?: number;
    /** The signature check, where WebCrypto has no Ed25519 (React Native: signet-license/expo). */
    verifySignature?: VerifySignature;
};
export declare function decideValidate(statusCode: number | null, body: unknown, verify: (token: string) => Promise<VerifyResult>): Promise<{
    action: Action;
    claims?: Claims;
}>;
/** Numeric dotted comparison: 1.10.0 > 1.9.2. ponytail: pre-release tags are
    ignored; use a semver library if you ship them. */
export declare function compareVersions(a: string, b: string): number;
export declare class LicenseClient {
    private base;
    private opts;
    constructor(opts: ClientOptions);
    private verify;
    private body;
    /** null status = network error or timeout; body is parsed JSON, or the raw text. */
    private call;
    private static refusal;
    /** Activate this machine or site. Throws LicenseError with a sentence to show. */
    activate(key: string, opts?: {
        email?: string;
    }): Promise<Claims>;
    /** The stored license, checked offline. Call it on every use; it never touches the network. */
    status(): Promise<LicenseStatus>;
    /** Gate features on entitlements from a verified token, never on a flag the user can edit. */
    hasEntitlement(name: string): Promise<boolean>;
    /** The background re-check. Replaces the token, keeps it, or drops the license
        exactly as the spec's table says. Never throws. */
    revalidate(): Promise<Action | 'none'>;
    /** Call at startup and on a timer: re-checks once `everyDays` have passed since the
        last success, and retries failed attempts after 6 hours. Never blocks on errors. */
    revalidateIfDue(everyDays?: number): Promise<Action | 'none' | 'not-due'>;
    /** Free this seat. The local license is removed when the server confirms (or says it
        wasn't active); a network failure throws and keeps it, so the user can retry. */
    deactivate(): Promise<void>;
    /** The newest release when it is newer than `currentVersion`, else null. Pass
        `target` (e.g. 'windows-x86_64', 'darwin-aarch64', 'linux-x86_64') to get that
        platform's build and its signature. Throws LicenseError when the license can't
        get updates (expired, revoked, refunded). */
    checkForUpdate(currentVersion: string, opts?: {
        channel?: string;
        target?: string;
    }): Promise<Update | null>;
}
/** Keeps the license in memory only: for tests and short-lived scripts. */
export declare function memoryStorage(initial?: Stored | null): Storage;
/** Browsers, Electron renderers and Tauri webviews. */
export declare function localStorageStorage(name?: string): Storage;
