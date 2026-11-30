#!/usr/bin/env bash
# Runs the instrumented smoke suite on an already booted emulator with the app
# provisioned as device owner. Called by .github/workflows/device-matrix.yml from
# inside reactivecircus/android-emulator-runner; also usable by hand against a
# throwaway emulator (never against a pilot tablet: it sets the device owner).
#
#   ./gradlew assembleDebug assembleDebugAndroidTest
#   bash .github/scripts/device-matrix-tests.sh [output-dir]
set -euo pipefail

OUT="${1:-device-matrix-output}"
APP_ID="com.example.lockdowndpc"
ADMIN="${APP_ID}/.admin.LockdownAdminReceiver"
APP_APK="app/build/outputs/apk/debug/app-debug.apk"
TEST_APK="app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
RUNNER="${APP_ID}.test/androidx.test.runner.AndroidJUnitRunner"

mkdir -p "$OUT"
started=$(date +%s)

adb wait-for-device
until [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = "1" ]; do sleep 2; done
sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
release=$(adb shell getprop ro.build.version.release | tr -d '\r')
echo "Emulator: API ${sdk} (Android ${release})"

# Keep the screen on and the keyguard away so the kiosk host can resume.
adb shell svc power stayon true || true
adb shell wm dismiss-keyguard || true
adb shell input keyevent 82 || true

adb install -r -t "$APP_APK"
adb install -r -t "$TEST_APK"

adb shell dumpsys account > "$OUT/accounts-before.txt" || true

# Same provisioning path the runbook uses for bench devices. Device Owner needs
# a device with no accounts. Some newer emulator images pre-create one (seen on
# the API 37 google_apis image). On a throwaway emulator, disabling the
# authenticator that owns each account hides it from the platform's check.
adb shell dpm set-device-owner "$ADMIN" > "$OUT/set-device-owner.txt" 2>&1 || true
cat "$OUT/set-device-owner.txt"
if ! grep -q "^Success" "$OUT/set-device-owner.txt"; then
  types=$(grep -oE 'Account \{name=[^,]*, type=[^}]*\}' "$OUT/accounts-before.txt" \
    | sed -E 's/.*type=([^}]*)\}/\1/' | sort -u)
  for type in $types; do
    pkg=$(grep -F "AuthenticatorDescription {type=${type}}" "$OUT/accounts-before.txt" \
      | grep -oE 'ComponentInfo\{[^/]+' | head -1 | sed 's/ComponentInfo{//')
    echo "Emulator has an account of type ${type} (authenticator: ${pkg:-unknown})"
    if [ -n "$pkg" ] && [ "$pkg" != "android" ]; then
      adb shell pm disable-user --user 0 "$pkg" || true
    fi
  done
  adb shell dumpsys account > "$OUT/accounts-after.txt" || true
  adb shell dpm set-device-owner "$ADMIN" 2>&1 | tee "$OUT/set-device-owner-retry.txt"
  grep -q "^Success" "$OUT/set-device-owner-retry.txt"
fi
adb shell dumpsys device_policy > "$OUT/device_policy.txt" || true

adb logcat -c || true
adb logcat -v threadtime > "$OUT/logcat.txt" 2>&1 &
logcat_pid=$!
trap 'kill "$logcat_pid" 2>/dev/null || true' EXIT

set +e
adb shell am instrument -w -e requireDeviceOwner true "$RUNNER" | tee "$OUT/instrument.txt"
set -e

elapsed=$(( $(date +%s) - started ))
echo "API ${sdk}: on-device phase took ${elapsed}s" | tee "$OUT/timing.txt"

# `am instrument` exits 0 even when tests fail; judge by its summary line.
if grep -q '^OK (' "$OUT/instrument.txt" && ! grep -q 'OK (0 tests)' "$OUT/instrument.txt"; then
  echo "Instrumented tests passed on API ${sdk}."
  exit 0
fi
echo "::error::Instrumented tests failed on API ${sdk}; see the device-matrix artifact."
exit 1
