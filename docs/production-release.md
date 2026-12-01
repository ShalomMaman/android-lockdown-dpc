# Production identity and signing

The production path is intentionally separate from the existing pilot:

- Every build uses the application ID `il.co.shalommaman.deviceguard`, which replaced the template ID `com.example.lockdowndpc` (see [app-id-migration](app-id-migration.md)). A normal build uses the pilot signer and deliberately embeds no update channel.
- The explicit pilot init path embeds only the committed public pilot URL/key and can update the existing Device Owner test device.
- A production build uses the same application ID, requires an external signing key, and sets `BuildConfig.PRODUCTION_PROFILE`, which alone selects the hardened `SystemPolicyProfile.PRODUCTION` defaults. Keys and secrets never live in this repository.

> Finalize the organization name and application ID before provisioning the first customer device. Changing either after release is a migration, not a normal update.

## Signing material

Store the keystore in an organizational vault with an encrypted backup, outside the project directory. Provide these values through a CI secret store, local environment variables, or an untracked `~/.gradle/gradle.properties` file:

```properties
deviceGuardStoreFile=/absolute/secure/path/device-guard-production.jks
deviceGuardStorePassword=REDACTED
deviceGuardKeyAlias=device-guard-production
deviceGuardKeyPassword=REDACTED
```

Equivalent environment variables are:

```text
DEVICE_GUARD_STORE_FILE
DEVICE_GUARD_STORE_PASSWORD
DEVICE_GUARD_KEY_ALIAS
DEVICE_GUARD_KEY_PASSWORD
DEVICE_GUARD_UPDATE_MANIFEST_URL
DEVICE_GUARD_UPDATE_PUBLIC_KEY
DEVICE_GUARD_UPDATE_PUBLIC_KEY_SHA256
```

The final three values enable the signed update channel. The manifest URL must use HTTPS. The public key is an EC SubjectPublicKeyInfo value encoded as X.509 DER and then Base64. Its matching private key is separate from the APK-signing key and is used only to sign update manifests. The SHA-256 value is the fingerprint of the decoded public-key DER bytes. A production build fails if any value is missing, the key is not valid P-256 EC/X.509, or the approved fingerprint does not match.

## Build

The production init script is an explicit switch. Without an init script Gradle produces a channel-disabled development/pilot-compatible APK; `pilot-update.init.gradle.kts` is the separate public pilot channel; `production.init.gradle.kts` is production.

```bash
./gradlew -I gradle/production.init.gradle.kts clean assembleRelease lintRelease test
```

Verify identity and signer before publishing:

```bash
apkanalyzer manifest application-id app/build/outputs/apk/release/app-release.apk
apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk
```

Do not distribute an APK if its application ID is not `il.co.shalommaman.deviceguard`, it uses a debug certificate, or its certificate fingerprint differs from the approved organizational record.

## Provisioning

The source namespace remains `com.example.lockdowndpc`, so the receiver class keeps that package while the application ID is `il.co.shalommaman.deviceguard`. Pilot and production APKs therefore share one provisioning component; see the identity table in [provisioning](provisioning.md#the-identity-being-provisioned).

Use the fully qualified component name:

```bash
adb shell dpm set-device-owner \
  il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver
```

The same value is required in `android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME` during QR provisioning.

## Recovery caveats before a customer rollout

Ordinary and pilot builds use the pilot-compatible signing config. Only the explicit pilot-channel build embeds its update endpoint and public verification key. Nothing in this repository configures a production secret, and none is required for the pilot build.

Before enabling kiosk mode on any device that is not physically at hand:

- Confirm the administrator PIN is known to more than one person and that a current recovery code is stored securely off the device. Without both, the only exit from an active kiosk is re-provisioning, which destroys local data.
- Confirm the responsible administrator has been briefed on the kiosk entry gesture documented in [`docs/kiosk-mode.md`](kiosk-mode.md#administrator-entry-from-inside-kiosk).
- Treat kiosk mode as unproven until it has been exercised on a Device Owner-provisioned handset of the same model and Android build. Lock task behaviour, HOME-preference persistence across reboot, and the completeness of the escape-surface catalogue are all OEM-specific and are **not** verified by the unit tests.
- Verify that a kiosk-off device still reports a verified policy apply on the target hardware, so that the kiosk reconciliation added in 0.5 has not turned ordinary managed filtering into a reported failure.

## Pilot-to-production migration

Pilot and production now share the application ID, so the remaining difference is the signing certificate. Android accepts an update only from the same signer or from a rotated signer whose signing lineage includes it (APK Signature Scheme v3, Android 9+). Without such a rotation, moving a pilot device to a production-signed APK is a factory reset followed by fresh provisioning.

Devices still enrolled under the retired template ID `com.example.lockdowndpc` are a different application altogether and must be re-enrolled; see [app-id-migration](app-id-migration.md).

Official references: [application ID and namespace](https://developer.android.com/build/configure-app-module), [app signing and updates](https://developer.android.com/studio/publish/app-signing), and [building a DPC](https://developer.android.com/work/dpc/build-dpc).
