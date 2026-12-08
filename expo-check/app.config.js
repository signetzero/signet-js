// The on-device check app for signet-license/expo (index.js). Plain HTTP is allowed only
// because the throwaway test server has no TLS; apps talk to the license server over HTTPS.
const { withAndroidManifest } = require('expo/config-plugins')

module.exports = () => withAndroidManifest({
  name: 'Signet check',
  slug: 'signet-expo-check',
  version: '1.0.0',
  scheme: 'signetcheck',
  android: { package: 'test.signet.expocheck' },
  ios: { bundleIdentifier: 'test.signet.expocheck' },
}, (c) => {
  c.modResults.manifest.application[0].$['android:usesCleartextTraffic'] = 'true'
  return c
})
