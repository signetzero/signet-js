#!/usr/bin/env bash
# Installs the release build on the running emulator, opens it with the throwaway server's
# ids (its ids.json, the only argument) and waits for the app's result line. Run by
# expo-android.yml from this folder, inside the emulator step.
set -u
ids="$1"
token=$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['console_token'])" "$ids")
license=$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['license_id'])" "$ids")
echo "::add-mask::$token"
adb reverse tcp:5191 tcp:5191
adb install -r android/app/build/outputs/apk/release/app-release.apk
adb logcat -c
adb shell am start -W -a android.intent.action.VIEW -d "signetcheck://run/$token/$license" test.signet.expocheck
line=""
for i in $(seq 150); do
  line=$(adb logcat -d -s ReactNativeJS:V | tr -d '\r' | grep -m1 -o "SIGNET-CHECK.*")
  [ -n "$line" ] && break
  sleep 2
done
echo "${line:-SIGNET-CHECK no result after 5 minutes}"
[ "$line" = "SIGNET-CHECK PASS" ] && exit 0
adb logcat -d -s ReactNativeJS:V AndroidRuntime:E | tail -n 80
exit 1
