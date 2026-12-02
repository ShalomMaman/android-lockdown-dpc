#!/usr/bin/env bash
# Runs the instrumented suite (the kiosk smoke test, RemoteOnArtTest and, in
# its own process, the school-hours tile test) on an
# already booted emulator with the app provisioned as device owner. Called by
# .github/workflows/device-matrix.yml from inside
# reactivecircus/android-emulator-runner; also usable by hand against a
# throwaway emulator (never against a pilot tablet: it sets the device owner).
#
#   ./gradlew assembleDebug assembleDebugAndroidTest
#   bash .github/scripts/device-matrix-tests.sh [output-dir]
set -euo pipefail

OUT="${1:-device-matrix-output}"
# applicationId; the classes keep the com.example.lockdowndpc namespace.
APP_ID="il.co.shalommaman.deviceguard"
ADMIN="${APP_ID}/com.example.lockdowndpc.admin.LockdownAdminReceiver"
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
adb shell pm list users > "$OUT/users.txt" || true

# Same provisioning path the runbook uses for bench devices. Device Owner needs
# a device with no accounts. Newer images (seen on API 37 google_apis) refuse
# with "already some accounts" for a while after boot even when `dumpsys
# account` lists none, so retry for up to two minutes before failing.
owner_set=false
for attempt in $(seq 1 12); do
  adb shell dpm set-device-owner "$ADMIN" > "$OUT/set-device-owner.txt" 2>&1 || true
  if grep -q '^Success' "$OUT/set-device-owner.txt"; then
    owner_set=true
    break
  fi
  echo "set-device-owner attempt ${attempt} refused: $(grep -m1 -E 'Exception|Error' "$OUT/set-device-owner.txt" || true)"
  sleep 10
done
cat "$OUT/set-device-owner.txt"
adb shell dumpsys account > "$OUT/accounts-after.txt" || true
if [ "$owner_set" != true ]; then
  echo "::error::Could not provision the app as device owner on API ${sdk}."
  exit 1
fi
adb shell dumpsys device_policy > "$OUT/device_policy.txt" || true

adb logcat -c || true
adb logcat -v threadtime > "$OUT/logcat.txt" 2>&1 &
logcat_pid=$!
trap 'kill "$logcat_pid" 2>/dev/null || true' EXIT

# The school-hours tile test runs in its own instrumentation process. Its
# kiosk suspends every browser, and on Android 8/9 images Chrome is the WebView
# provider: suspending it kills every process that loaded the WebView, which
# after the multi-site smoke test is the shared instrumentation process.
TILE_TEST="com.example.lockdowndpc.devicematrix.SchoolHoursTileClosingTest"

set +e
adb shell am instrument -w -e requireDeviceOwner true -e notClass "$TILE_TEST" "$RUNNER" \
  | tee "$OUT/instrument.txt"
adb shell am instrument -w -e requireDeviceOwner true -e isolatedTileTest true -e class "$TILE_TEST" "$RUNNER" \
  | tee "$OUT/instrument-tile.txt"
set -e

elapsed=$(( $(date +%s) - started ))
echo "API ${sdk}: on-device phase took ${elapsed}s" | tee "$OUT/timing.txt"

# `am instrument` exits 0 even when tests fail; judge each run by its summary line.
passed() {
  grep -q '^OK (' "$1" && ! grep -q 'OK (0 tests)' "$1"
}
if passed "$OUT/instrument.txt" && passed "$OUT/instrument-tile.txt"; then
  echo "Instrumented tests passed on API ${sdk}."
  exit 0
fi
echo "::error::Instrumented tests failed on API ${sdk}; see the device-matrix artifact."
exit 1
