# Signet JavaScript / TypeScript SDK

[Signet](https://signetzero.com/) licensing for apps built on JavaScript: Node CLIs, Electron, Tauri, web apps.
Activate a key, check it offline on every use, re-check it in the background,
free the seat, and find updates. No dependencies: tokens are verified with the
Ed25519 support built into Node 20+, Electron, Deno, Bun and current browsers.

Setup, from the console to the first check, is in the [JavaScript SDK guide](https://signetzero.com/docs/sdks/javascript-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run
every case in the kit's test vectors.

## Install

```
npm install signet-license
```

## Quick start (Node CLI or Electron main process)

```ts
import { LicenseClient, LicenseError } from 'signet-license'
import { fileStorage, machineInstance } from 'signet-license/node'

const dataDir = '/path/to/your/app/data'
const license = new LicenseClient({
  serverUrl: 'https://api.example.com/t/your-account', // from the console (Settings)
  product: 'my-app',                                  // the product's ID
  publicKey: '<64 hex characters>',                   // embed it; never fetch it
  instance: await machineInstance(`${dataDir}/install-id`, 'Office laptop'),
  storage: fileStorage(`${dataDir}/license.json`),
})

// Activation screen
try {
  await license.activate(keyTheUserTyped)
} catch (e) {
  if (e instanceof LicenseError) showMessage(e.detail) // a sentence written for the user
}

// On every use: offline, instant
const { state, claims } = await license.status() // 'active' | 'grace' | 'expired' | 'none'
if (await license.hasEntitlement('pro')) enablePro()
if (state === 'grace') showRenewalNotice(claims.expires_at)

// At startup and once a day: re-checks every 5 days, never blocks, never throws
license.revalidateIfDue().catch(() => {})
setInterval(() => license.revalidateIfDue().catch(() => {}), 24 * 3600 * 1000)
```

## Browsers, Electron renderers, Tauri

Use `localStorageStorage()` and a machine ID you keep yourself:

```ts
import { LicenseClient, instanceId, localStorageStorage } from 'signet-license'

let seed = localStorage.getItem('install-id')
if (!seed) localStorage.setItem('install-id', (seed = crypto.randomUUID()))

const license = new LicenseClient({
  serverUrl, product: 'my-app', publicKey,
  instance: { type: 'machine', id: await instanceId(seed) },
  storage: localStorageStorage(),
})
```

For something served on a domain, send the domain instead:
`instance: { type: 'domain', id: 'shop.example.com' }`.

## Expo and React Native

React Native's engine has no WebCrypto, so `signet-license/expo` brings its own
Ed25519 check (written to RFC 8032, like the Python and .NET SDKs) and keeps the
license and the install ID in the device's secure storage: the Keychain on iOS, the
Keystore on Android. It uses your app's `expo-crypto` and `expo-secure-store`, so the
SDK itself still has no dependencies.

```
npx expo install expo-crypto expo-secure-store
```

```ts
import * as Crypto from 'expo-crypto'
import * as SecureStore from 'expo-secure-store'
import { LicenseClient } from 'signet-license'
import { expoSetup } from 'signet-license/expo'

export async function makeLicense() {
  return new LicenseClient({
    serverUrl: 'https://api.example.com/t/your-account', // add /sandbox while testing
    product: 'my-app',
    publicKey: LICENSE_PUBLIC_KEY, // embed it; never fetch it
    ...(await expoSetup({ Crypto, SecureStore })),
  })
}
```

Call it once at startup and keep the client. Re-check when the app becomes active
(`AppState` turning `'active'`): `license.revalidateIfDue().catch(() => {})`.

- **Reinstalls:** iOS currently keeps Keychain items when an app is deleted, so a
  reinstall on the same iPhone is the same machine. Android deletes the app's secure
  storage with it; to keep the seat across reinstalls there, pass
  `seed: Application.getAndroidId()` (expo-application), which is sent only as its
  SHA-256.
- **Both items stay on the device** (readable after the first unlock, never synced):
  a phone restored from a backup activates again.
- **Store rules:** Apple and Google generally require their own in-app purchases to
  unlock features in store apps. License keys fit business and enterprise apps, apps
  installed outside the stores where that's allowed, and apps where a customer uses
  what they bought elsewhere where the rules permit it. Check the current App Store
  and Google Play rules before you ship.
- **Expo SDK 53 or newer**, where Metro reads the package's `exports`. On older
  versions set `resolver.unstable_enablePackageExports = true` in `metro.config.js`.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no
  HMAC), the signature over the bytes as received, `exp`, then product and
  instance. `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed
  attempt is retried after 6 hours.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing.
- **Paths are appended to your account URL**, never resolved against the host,
  so `/t/<account>` is kept. The same goes for update download links.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```ts
const update = await license.checkForUpdate(app.getVersion()) // null when up to date
if (update) download(update.download_url) // valid for 15 minutes
```

With a build per platform (added under Releases → Platform builds), ask for yours
and check your own update signature before installing:

```ts
const update = await license.checkForUpdate(app.getVersion(), { target: 'windows-x86_64' })
```

Tauri and Sparkle apps don't need this SDK for updates: point their built-in
updater at the server's Tauri endpoint or appcast (see the spec's Updates section).

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point `serverUrl` at `<your server URL>/sandbox` and use the sandbox public key
from `<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`,
`TEST-EXPIRED`, `TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as
the spec lists. The sandbox key must never ship in your app: switch to the live
key and server URL for release builds.

## Development

```
pnpm install
pnpm test     # builds, then runs the kit's test vectors and the client tests
```

`test/expo.test.mjs` runs the Expo setup the way React Native would, with WebCrypto,
`TextDecoder`, `TextEncoder`, `atob`, `URL`, `URLSearchParams` and
`AbortSignal.timeout` removed, and checks the built-in Ed25519 against Node's on
random keys. With `SIGNET_E2E` set, both end to end tests run against
`scripts/sdk_e2e_server.py`.

`expo-check/` is a small Expo app that runs the same on a device: a release build (real
Hermes, expo-crypto and expo-secure-store) with this package installed from the zip the
console hands out, the kit's vectors, then the end to end flow. GitHub Actions runs it on
an Android emulator (`.github/workflows/expo-android.yml`).

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
