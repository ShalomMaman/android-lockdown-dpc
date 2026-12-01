# Pilot APK signing: fail-closed builds and key rotation

## How release builds are signed

A release APK is signed only by an external signer:

| Build | Signer | How it is selected |
| --- | --- | --- |
| Pilot channel (`pilotChannelRelease`) | The pilot key from `DEVICE_GUARD_PILOT_*` | `-I gradle/pilot-update.init.gradle.kts` plus all four environment values |
| Production | The production key | `-I gradle/production.init.gradle.kts` plus its signing settings |
| CI and local verification | A throwaway key generated under `.gradle/` | Explicit `-PdeviceGuardUnpublishedReleaseSigner=true` |

Without one of these, any task that packages a release APK stops before doing
work with "Release signing requires an external signer". The shared Android
debug keystore is never used for a release APK. `pilotChannelRelease` also
refuses the throwaway signer, so a CI-signed APK can never pass the publishing
gate. APKs signed by the throwaway key are for verification only and must never
be distributed; no enrolled device trusts that key.

Local release verification:

```bash
./gradlew -PdeviceGuardUnpublishedReleaseSigner=true test lintRelease assembleRelease
```

## Why the pilot key should be rotated

The enrolled pilot devices trust the certificate pinned as `apkSignerSha256` in
[`updates/pilot/channel.json`](../updates/pilot/channel.json). That certificate
is a debug-type certificate (`CN=Android Debug`). Moving to a dedicated release
key without resetting devices uses APK Signature Scheme v3 key rotation:
the new APK carries a signed proof-of-rotation lineage (old key → new key).

- Android 9 (API 28) and later accept an update whose lineage contains the
  installed signer. The pilot Galaxy Tab A11 qualifies.
- Device Guard's own pre-install check accepts the same thing: the candidate's
  `signingCertificateHistory` must contain the installed signer
  (`SecureUpdateManager.isSignerAuthorized`).
- Devices on API 26–27 keep verifying the v1/v2 signature made by the old key.

The publishing workflow and `tools/update_drill.py` pin exactly one signer, so
the rotation release itself is produced by hand, once. After that, normal
automated releases continue with the new key.

## Rotation runbook (owner, offline, trusted machine)

Requirements: Android SDK build-tools 33 or newer (`apksigner` with
`--rotation-min-sdk-version`), the current pilot keystore (the one stored in
`PILOT_SIGNING_KEYSTORE_B64`) and its passwords, the offline metadata key.
Never commit any key, keystore, lineage file or password.

1. **Back up the current pilot keystore** to two offline locations. It is
   needed again in step 4 and for devices that miss the rotation release.

2. **Create the new release key** (offline):

   ```bash
   keytool -genkeypair -keystore /secure/offline/device-guard-pilot-release.p12 \
     -storetype PKCS12 -alias device-guard-pilot -keyalg RSA -keysize 4096 \
     -validity 10950 -dname "CN=Device Guard Pilot Release, O=<owner>"
   ```

3. **Create the lineage** (old → new):

   ```bash
   apksigner rotate --out /secure/offline/pilot-lineage.bin \
     --old-signer --ks /secure/offline/current-pilot.keystore --ks-key-alias <current-alias> \
     --new-signer --ks /secure/offline/device-guard-pilot-release.p12 --ks-key-alias device-guard-pilot
   apksigner lineage --in /secure/offline/pilot-lineage.bin --print-certs
   ```

   The lineage must list the current pilot certificate (matching
   `apkSignerSha256` in `channel.json`) first and the new certificate second.

4. **Build the rotation release with the current key.** Merge the version bump
   for the next pilot as usual, then on the trusted machine build it with the
   *current* pilot key:

   ```bash
   export DEVICE_GUARD_PILOT_STORE_FILE=/secure/offline/current-pilot.keystore
   export DEVICE_GUARD_PILOT_STORE_PASSWORD=... DEVICE_GUARD_PILOT_KEY_ALIAS=... DEVICE_GUARD_PILOT_KEY_PASSWORD=...
   ./gradlew -I gradle/pilot-update.init.gradle.kts --no-daemon clean pilotChannelRelease
   ```

5. **Re-sign with the lineage** (v1/v2 stay on the old key; v3 moves to the new
   key from API 28):

   ```bash
   apksigner sign --in app/build/outputs/apk/release/app-release.apk \
     --out device-guard-pilot-vX.Y.Z.apk \
     --ks /secure/offline/current-pilot.keystore --ks-key-alias <current-alias> \
     --next-signer --ks /secure/offline/device-guard-pilot-release.p12 --ks-key-alias device-guard-pilot \
     --lineage /secure/offline/pilot-lineage.bin --rotation-min-sdk-version 28
   apksigner verify -v --print-certs device-guard-pilot-vX.Y.Z.apk
   apksigner lineage --in device-guard-pilot-vX.Y.Z.apk --print-certs
   ```

   Record the new certificate's SHA-256 (`apksigner` prints it as
   "certificate SHA-256 digest").

6. **Rehearse on a test device first.** Install the currently published pilot
   APK on a spare device, then `adb install -r device-guard-pilot-vX.Y.Z.apk`.
   It must update in place without uninstalling. Then confirm a self-update
   through the app on that device if possible.

7. **Publish the rotation release by hand**, mirroring the protected workflow:
   upload the APK as an immutable GitHub prerelease asset, then sign the
   envelope with the offline metadata key, passing the *new* certificate:

   ```bash
   python3 tools/publish_update.py --apk device-guard-pilot-vX.Y.Z.apk \
     --apk-url https://github.com/ShalomMaman/android-lockdown-dpc/releases/download/pilot-vX.Y.Z/device-guard-pilot-vX.Y.Z.apk \
     --expected-package com.example.lockdowndpc --expected-signer-sha256 <new-cert-sha256> \
     --private-key /secure/offline/device-guard-pilot-update.pem \
     --expected-metadata-key-sha256 c83816c000a61a600d90b8d4dab4a63aa27585292d605938ba8104b6559955cc \
     --key-passphrase-env DEVICE_GUARD_UPDATE_KEY_PASSWORD --output latest.json
   ```

   Open one PR that updates `updates/pilot/latest.json` and sets
   `apkSignerSha256` in `updates/pilot/channel.json` to the new certificate.

8. **Confirm the pilot device updated** (Settings → Apps → version, or the
   console's update status) before changing anything else.

9. **Switch CI to the new key**: replace `PILOT_SIGNING_KEYSTORE_B64`,
   `PILOT_SIGNING_STORE_PASSWORD`, `PILOT_SIGNING_KEY_ALIAS` and
   `PILOT_SIGNING_KEY_PASSWORD` in the `pilot-release` environment. From now on
   the protected workflow signs with the new key alone, which every device that
   installed the rotation release accepts.

10. **Keep the old keystore and the lineage offline.** A device that missed the
    rotation release can only be brought forward by a lineage-signed APK
    (repeat steps 4–7 for it). Retire the old key only when no device runs a
    pre-rotation build.

Rollback: until step 9, nothing in CI has changed. If the rehearsal in step 6
fails, discard the new key and lineage and keep releasing with the current key.
