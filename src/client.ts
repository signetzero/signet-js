import type { VerifySignature } from './ed25519.js'
import { verifyToken, type Claims, type VerifyFailure, type VerifyResult } from './token.js'

export type Instance = { type: 'machine' | 'domain'; id: string; label?: string }

/** What the client keeps between runs. Treat it like a password: never log it. */
export type Stored = {
  key: string
  token: string
  /** Unix seconds of the last successful re-check (or activation). */
  checkedAt: number
  /** Unix seconds of the last re-check attempt, successful or not. */
  triedAt?: number
}

export interface Storage {
  get(): Stored | null | Promise<Stored | null>
  set(value: Stored): void | Promise<void>
  clear(): void | Promise<void>
}

export type LicenseState = 'active' | 'grace' | 'expired' | 'none'

export type LicenseStatus = {
  state: LicenseState
  /** Present for active and grace. */
  claims?: Claims
  /** Why there is no usable license, when one is stored but doesn't verify. */
  reason?: VerifyFailure
}

export type Action = 'replace' | 'keep' | 'drop'

export type Update = {
  latest: string
  changelog?: string
  /** Absolute and short-lived (15 minutes): download right away. */
  download_url: string
  /** Your own update signature for a platform build: verify it before installing. */
  signature?: string
  [meta: string]: unknown
}

/** A refusal from the server. `detail` is a sentence written for the user: show it as is. */
export class LicenseError extends Error {
  constructor(public status: number | null, public detail: string) {
    super(detail)
    this.name = 'LicenseError'
  }
}

export type ClientOptions = {
  /** Your account's server URL from the console, e.g. https://api.example.com/t/acme
      (append /sandbox while developing). */
  serverUrl: string
  product: string
  /** The live public key, embedded at build time. Never fetched at runtime. */
  publicKey: string | Uint8Array
  instance: Instance
  storage: Storage
  fetch?: typeof fetch
  timeoutMs?: number
  /** The signature check, where WebCrypto has no Ed25519 (React Native: signet-license/expo). */
  verifySignature?: VerifySignature
}

const now = () => Math.floor(Date.now() / 1000)
const DAY = 86400
const RETRY = 6 * 3600 // after a failed re-check

/* The re-check table from spec.md, as a pure function so the test vectors can
   drive it. statusCode null = network error. An answer that can't be verified is
   no answer: only three definitive verdicts ever remove a license. */
export async function decideValidate(
  statusCode: number | null,
  body: unknown,
  verify: (token: string) => Promise<VerifyResult>,
): Promise<{ action: Action; claims?: Claims }> {
  const b = body && typeof body === 'object' ? (body as { status?: unknown; token?: unknown; detail?: unknown }) : null
  if (statusCode === 200 && b) {
    if (b.status === 'revoked' || b.status === 'refunded') return { action: 'drop' }
    if (b.status === 'ok' && typeof b.token === 'string') {
      const v = await verify(b.token)
      if (v.valid) return { action: 'replace', claims: v.claims }
    }
    return { action: 'keep' }
  }
  if (statusCode === 404 && b &&
      (b.detail === 'Instance not activated' || b.detail === 'Unknown license key for this product')) {
    return { action: 'drop' }
  }
  return { action: 'keep' }
}

/** Numeric dotted comparison: 1.10.0 > 1.9.2. ponytail: pre-release tags are
    ignored; use a semver library if you ship them. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/).map((x) => parseInt(x, 10) || 0)
  const pb = b.split(/[.+-]/).map((x) => parseInt(x, 10) || 0)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0)
    if (d) return d < 0 ? -1 : 1
  }
  return 0
}

export class LicenseClient {
  private base: string
  private opts: ClientOptions

  constructor(opts: ClientOptions) {
    // HTTPS only; plain HTTP is for a local development server. Read by hand: React
    // Native's URL can't give the host.
    const u = /^(https?):\/\/(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:]+)/i.exec(opts.serverUrl.trim())
    const scheme = u?.[1]?.toLowerCase()
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u?.[2]?.toLowerCase() ?? '')
    if (scheme !== 'https' && !(scheme === 'http' && local)) {
      throw new Error('serverUrl must use https (http is allowed for localhost only)')
    }
    // Append to the URL as given: resolving against the host would lose /t/<account>.
    this.base = opts.serverUrl.replace(/\/+$/, '')
    this.opts = opts
  }

  private verify = (token: string) => verifyToken(token, {
    publicKey: this.opts.publicKey, product: this.opts.product, instance: this.opts.instance.id,
    verifySignature: this.opts.verifySignature,
  })

  private body(key: string, email?: string) {
    return {
      license_key: key,
      product: this.opts.product,
      instance: this.opts.instance,
      ...(email ? { email } : {}),
    }
  }

  /** null status = network error or timeout; body is parsed JSON, or the raw text. */
  private async call(method: 'GET' | 'POST', path: string, body?: unknown,
    headers?: Record<string, string>): Promise<{ status: number | null; body: unknown }> {
    // A timer, not AbortSignal.timeout: React Native has no such method.
    const abort = new AbortController()
    const timer = setTimeout(() => abort.abort(), this.opts.timeoutMs ?? 10_000)
    try {
      const r = await (this.opts.fetch ?? fetch)(this.base + path, {
        method,
        headers: body === undefined && !headers ? undefined : { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: abort.signal,
      })
      const text = await r.text()
      let parsed: unknown = text
      try { parsed = JSON.parse(text) } catch { /* not JSON: a proxy or captive portal */ }
      return { status: r.status, body: parsed }
    } catch {
      return { status: null, body: null }
    } finally {
      clearTimeout(timer)
    }
  }

  private static refusal(status: number | null, body: unknown): LicenseError {
    const detail = body && typeof body === 'object' && typeof (body as { detail?: unknown }).detail === 'string'
      ? (body as { detail: string }).detail : ''
    if (status === null) return new LicenseError(null, "Couldn't reach the license server. Try again later.")
    if (status === 429) return new LicenseError(429, detail || 'Too many attempts. Wait a minute and try again.')
    if (status >= 500) return new LicenseError(status, 'The license server is having trouble. Try again later.')
    return new LicenseError(status, detail || `The license server refused (${status}).`)
  }

  /** Activate this machine or site. Throws LicenseError with a sentence to show. */
  async activate(key: string, opts: { email?: string } = {}): Promise<Claims> {
    const r = await this.call('POST', '/v1/activate', this.body(key.trim(), opts.email))
    if (r.status !== 200) throw LicenseClient.refusal(r.status, r.body)
    const token = (r.body as { token?: unknown })?.token
    const v = typeof token === 'string' ? await this.verify(token) : null
    if (!v?.valid) throw new LicenseError(200, "The server's answer couldn't be verified. Nothing was stored.")
    const t = now()
    await this.opts.storage.set({ key: key.trim(), token: token as string, checkedAt: t, triedAt: t })
    return v.claims
  }

  /** The stored license, checked offline. Call it on every use; it never touches the network. */
  async status(): Promise<LicenseStatus> {
    const s = await this.opts.storage.get()
    if (!s) return { state: 'none' }
    const v = await this.verify(s.token)
    if (v.valid) return { state: v.inGrace ? 'grace' : 'active', claims: v.claims }
    return v.reason === 'expired' ? { state: 'expired', reason: 'expired' } : { state: 'none', reason: v.reason }
  }

  /** Gate features on entitlements from a verified token, never on a flag the user can edit. */
  async hasEntitlement(name: string): Promise<boolean> {
    const s = await this.status()
    return !!s.claims?.entitlements.includes(name)
  }

  /** The background re-check. Replaces the token, keeps it, or drops the license
      exactly as the spec's table says. Never throws. */
  async revalidate(): Promise<Action | 'none'> {
    const s = await this.opts.storage.get()
    if (!s) return 'none'
    const r = await this.call('POST', '/v1/validate', this.body(s.key))
    const { action } = await decideValidate(r.status, r.body, this.verify)
    const t = now()
    if (action === 'replace') {
      await this.opts.storage.set({ ...s, token: (r.body as { token: string }).token, checkedAt: t, triedAt: t })
    } else if (action === 'drop') {
      await this.opts.storage.clear()
    } else {
      await this.opts.storage.set({ ...s, triedAt: t })
    }
    return action
  }

  /** Call at startup and on a timer: re-checks once `everyDays` have passed since the
      last success, and retries failed attempts after 6 hours. Never blocks on errors. */
  async revalidateIfDue(everyDays = 5): Promise<Action | 'none' | 'not-due'> {
    const s = await this.opts.storage.get()
    if (!s) return 'none'
    const t = now()
    if (t - s.checkedAt < everyDays * DAY || t - (s.triedAt ?? 0) < RETRY) return 'not-due'
    return this.revalidate()
  }

  /** Free this seat. The local license is removed when the server confirms (or says it
      wasn't active); a network failure throws and keeps it, so the user can retry. */
  async deactivate(): Promise<void> {
    const s = await this.opts.storage.get()
    if (!s) return
    const r = await this.call('POST', '/v1/deactivate', this.body(s.key))
    if (r.status !== 200 && r.status !== 404) throw LicenseClient.refusal(r.status, r.body)
    await this.opts.storage.clear()
  }

  /** The newest release when it is newer than `currentVersion`, else null. Pass
      `target` (e.g. 'windows-x86_64', 'darwin-aarch64', 'linux-x86_64') to get that
      platform's build and its signature. Throws LicenseError when the license can't
      get updates (expired, revoked, refunded). */
  async checkForUpdate(currentVersion: string, opts: { channel?: string; target?: string } = {}): Promise<Update | null> {
    const s = await this.opts.storage.get()
    if (!s) return null
    const q = Object.entries({
      product: this.opts.product, version: currentVersion,
      channel: opts.channel ?? 'stable', ...(opts.target ? { target: opts.target } : {}),
    }).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&') // no URLSearchParams: React Native's is partial
    const r = await this.call('GET', `/v1/update?${q}`, undefined, { 'X-License-Key': s.key })
    if (r.status === 404) return null // nothing published yet, or no build for this platform
    if (r.status !== 200) throw LicenseClient.refusal(r.status, r.body)
    const u = r.body as Update
    if (!u?.latest || compareVersions(u.latest, currentVersion) <= 0) return null
    // download_url is relative to the account URL: appended to it like every path
    // here, never resolved against the host (that would lose /t/<account>).
    return { ...u, download_url: /^https?:\/\//.test(u.download_url) ? u.download_url : this.base + u.download_url }
  }
}

/** Keeps the license in memory only: for tests and short-lived scripts. */
export function memoryStorage(initial: Stored | null = null): Storage {
  let v = initial
  return { get: () => v, set: (x) => { v = x }, clear: () => { v = null } }
}

/** Browsers, Electron renderers and Tauri webviews. */
export function localStorageStorage(name = 'license'): Storage {
  return {
    get: () => {
      try { return JSON.parse(localStorage.getItem(name) ?? 'null') as Stored | null } catch { return null }
    },
    set: (x) => localStorage.setItem(name, JSON.stringify(x)),
    clear: () => localStorage.removeItem(name),
  }
}
