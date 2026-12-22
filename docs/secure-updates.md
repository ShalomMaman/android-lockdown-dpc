# Remote updates without ADB

Maakeh includes a self-update channel for a Device Owner installation. The channel is disabled by default and becomes active only when the build receives both an HTTPS manifest URL and an EC public key for metadata verification.

## Trust boundary

The file host is not trusted by itself. Before installation, the client requires every condition below:

1. The manifest has a valid ECDSA signature from the offline metadata key.
2. The package name matches the installed app and the version code is higher.
3. The APK URL and every redirect use HTTPS.
4. The downloaded size and SHA-256 match the signed manifest.
5. Android can parse the APK, and its package, version, and signing lineage match the authorized values and installed app.
6. Only then does the client open a `PackageInstaller.Session` for that package.

Any failure stops installation without pausing or weakening the protection policy. The app checks once after bootstrap and then daily with `JobScheduler`; it does not keep a network service resident in memory. An authorized administrator can also request an immediate check from the console.

## Build configuration

Ordinary builds are unconditionally channel-disabled and ignore ambient update
properties and environment variables. The one exception is the `remoteTest`
lab build, which reads only its own `deviceGuardRemoteTest*` settings; see
[Remote-test channel](#remote-test-channel). Build the existing public pilot channel
with one explicit command:

```bash
./gradlew -I gradle/pilot-update.init.gradle.kts --no-daemon --max-workers=2 clean pilotChannelRelease
```

That task validates the committed HTTPS URL and P-256 public key, checks the
approved key and APK-signer fingerprints, runs tests and lint, builds the APK,
and structurally reads its compiled `BuildConfig` from DEX. It fails if package,
version, signer, URL, or key drift, so it cannot silently emit a channel-disabled
pilot APK. No private material is used.

CI has no pilot key, so it uses the separate `ciPilotChannelRelease` task with
`-PdeviceGuardUnpublishedReleaseSigner=true`, which signs with a throwaway key
generated on the runner. That task requires exactly one valid signer and
verifies the complete compiled channel, but it deliberately does not approve
that certificate for distribution. Never publish its APK. The documented
`pilotChannelRelease` command remains the release gate: it refuses the throwaway
signer and requires the exact signer of the already enrolled pilot device.
Release builds never fall back to the Android debug keystore; see
[pilot signing and key rotation](pilot-signing-key-rotation.md).

Production remains a separate explicit build. These values are supported only
by the production init path as Gradle properties or environment variables:

```text
deviceGuardUpdateManifestUrl / DEVICE_GUARD_UPDATE_MANIFEST_URL
deviceGuardUpdatePublicKey / DEVICE_GUARD_UPDATE_PUBLIC_KEY
deviceGuardUpdatePublicKeySha256 / DEVICE_GUARD_UPDATE_PUBLIC_KEY_SHA256
```

The public key is a DER-encoded EC SubjectPublicKeyInfo value represented as Base64 without line breaks. Keep the metadata key separate from the APK-signing key. Generate an encrypted P-256 key pair outside the repository, for example:

```bash
openssl genpkey -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc \
  -out /secure/offline/device-guard-update-ec.pem

openssl pkey \
  -in /secure/offline/device-guard-update-ec.pem \
  -pubout -outform DER \
  | openssl base64 -A
```

Store the private key and passphrase in an organizational vault with encrypted backup and access control. The public key is not secret. The production build fails if either update configuration or APK-signing configuration is incomplete.

## Create a release

Pilot releases should normally use the protected GitHub workflow documented in
[`pilot-release-automation.md`](pilot-release-automation.md). After one explicit
dispatch from current `main`, it performs the build, signer and channel checks,
offline update drill, immutable Release publication, signed metadata Pull
Request, CI verification, merge, and public read-back. Ordinary merges never
publish a release.

The manual commands below remain the recovery and independent-audit path. They
are not the normal pilot publication procedure.

`tools/publish_update.py` verifies APK identity and signer, then runs the release-hardening check of `tools/verify_release_apk.py` (not debuggable, remote enrolment off, no lab code; `--dexdump` overrides the SDK lookup), before creating the signed manifest. It never overwrites an existing output unless `--force` is explicit.

```bash
./tools/publish_update.py \
  --apk /secure/releases/device-guard.apk \
  --apk-url https://HOST/releases/download/v0.4.2/device-guard.apk \
  --expected-package il.co.shalommaman.deviceguard \
  --expected-signer-sha256 CERTIFICATE_SHA256 \
  --private-key /secure/offline/device-guard-update-ec.pem \
  --expected-metadata-key-sha256 APPROVED_PUBLIC_KEY_DER_SHA256 \
  --key-passphrase-env DEVICE_GUARD_UPDATE_KEY_PASSWORD \
  --output /secure/releases/latest.json
```

Upload the immutable APK first, then atomically replace the stable `latest.json` consumed by devices. The signed manifest includes issue and expiration times. Clients reject validity periods above 91 days; the publisher defaults to 30 days. Refresh `latest.json` before expiration even when no APK version changes.

After uploading the immutable asset and creating the signed envelope, bind the
exact APK to the intended channel before replacing `updates/pilot/latest.json`:

```bash
python3 tools/verify_pilot_apk.py \
  --apk app/build/outputs/apk/release/app-release.apk \
  --expected-package il.co.shalommaman.deviceguard \
  --expected-version-code 14 --expected-version-name 0.5.4 \
  --expected-signer-sha256 25507e47f49cbacc8cad66ee4967b2bae3f22bbd26fbb4587e9326626669014b \
  --expected-manifest-url https://raw.githubusercontent.com/ShalomMaman/android-lockdown-dpc/main/updates/pilot/latest.json \
  --expected-public-key-file updates/pilot/public-key.pub \
  --expected-public-key-sha256 c83816c000a61a600d90b8d4dab4a63aa27585292d605938ba8104b6559955cc \
  --manifest /secure/releases/latest.json \
  --expected-apk-url https://github.com/ShalomMaman/android-lockdown-dpc/releases/download/pilot-v0.5.4/device-guard-pilot-v0.5.4.apk
```

This final gate verifies the manifest ECDSA signature, current validity, immutable
HTTPS asset URL, and exact APK hash, size, identity, version, signer, and embedded
channel. It uses only public material.

Before replacing `latest.json`, rehearse and record the offline half of the
update drill with `tools/update_drill.py`, which additionally proves that the
installed and candidate APKs form a legal in-place update pair and that the
envelope cannot be a downgrade or a replay. The full procedure, including the
on-device half this repository cannot automate, is in
[`update-drill.md`](update-drill.md). ADB must remain the working recovery path
until one real signed self-update from the installed version to a higher version
has completed on hardware.

The device also records the highest authorized version code it has accepted. A compromised file host therefore cannot replay an older signed manifest after the device has observed a newer one.

## Staged updates (pilot and general rings)

Each tablet is in a ring, set in **Classroom settings**, the local policy
document (`classroom.updateRing`, `classroom.updateDelayHours`) or the QR
(`--update-ring`, `--update-delay-hours`; `dg.class.update.*`):

- `pilot` installs a verified version as soon as it sees it;
- `general` (the default) installs it only once it has been published for at
  least the delay, **24 hours** by default (0–336).

"Published" is the envelope's signed `issuedAt`, a field the update key
already signs; no new field and no unsigned input is involved. A metadata
refresh re-signs the same `versionCode` with a later `issuedAt`, so the device
keeps the **earliest** `issuedAt` it has verified for that version: a refresh
never restarts the wait, and a new version starts its own. The ring check runs
after the signature, package, replay-floor and expiry checks and before the
download; it neither raises the replay floor nor skips any APK check. A waiting
version shows as `DEFERRED` ("installs from …"), is `update.deferred` in the
audit log and "update pending" in the health report, and a one-off job checks
again (re-verifying everything) a minute after it becomes eligible, besides the
daily check. An administrator who needs a tablet on a release now moves it to
the `pilot` ring.

## Bootstrap and rollback

A device running a version without the updater needs one bootstrap installation through ADB. Routine updates no longer need a computer after that, provided the device has network access and can reach the HTTPS channel. On Android 9 and newer the update jobs do not wait for Android to validate the network, so a network filter that intercepts the connectivity probe does not stop the check. Older versions still wait.

Android does not allow a normal update to replace an application ID or unrelated APK signer. The pilot channel now publishes `il.co.shalommaman.deviceguard` with its existing pilot signer; devices still on the retired `com.example.lockdowndpc` cannot take that update and must be re-enrolled ([app-id-migration](app-id-migration.md)). New customer devices must be provisioned with the production identity and key. Ship a corrective release or rollback as a new, higher `versionCode`, never as a downgrade.

On Android 9 and newer, the client accepts certificate rotation only when the new APK contains a platform-verified signing lineage that includes the currently installed signer. Multi-signer packages require an exact signer set and cannot use this rotation path. Rehearse every signer rotation on a test device before customer release: `tools/update_drill.py` deliberately reports any signer change as an unrecoverable in-place-update failure, because it compares digests and cannot see the lineage the platform would accept. A rotation that the drill refuses may still be legitimate — and must then be proven on hardware, following [`update-drill.md`](update-drill.md), rather than assumed.

## Remote-test channel

The `remoteTest` build (`il.co.shalommaman.deviceguard.remotetest`, lab signer,
remote enrolment on) is what remotely managed lab tablets run. Before this
channel existed it had no update path at all, so every fix meant a factory reset
and re-enrolment. With the channel, a tablet enrolled with a channel-enabled
remote-test APK takes later remote-test APKs in place, through the same client
checks as the pilot: signed manifest, package, higher `versionCode`, replay
floor, HTTPS, hash and size, and APK signer.

**Only tablets enrolled with a channel-enabled APK can update.** The URL and
key are compiled in. An APK built without them never checks for updates, and
the only way off it is another factory reset. Nothing at run time can add a
channel.

### Build settings

The `remoteTest` build type reads these settings. Each one is a Gradle property
or an environment variable; the property wins, and a blank value counts as
unset. Debug and release builds never read them.

| Gradle property | Environment variable | Meaning |
| --- | --- | --- |
| `deviceGuardRemoteTestUpdateManifestUrl` | `DEVICE_GUARD_REMOTE_TEST_UPDATE_MANIFEST_URL` | Clean HTTPS URL of the signed manifest. No credentials, query or fragment. |
| `deviceGuardRemoteTestUpdatePublicKey` | `DEVICE_GUARD_REMOTE_TEST_UPDATE_PUBLIC_KEY` | Channel metadata public key: EC **P-256**, DER SubjectPublicKeyInfo, Base64 on one line. |
| `deviceGuardRemoteTestApkSignerSha256` | `DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256` | SHA-256 of the remote-test APK signing certificate. Required when the channel is on. |
| `deviceGuardRemoteTestKeystore` | `DEVICE_GUARD_REMOTE_TEST_KEYSTORE` | Path of a durable, backed-up remote-test keystore outside the checkout. Required when the channel is on. |
| `deviceGuardRemoteTestVersionCode` | `DEVICE_GUARD_REMOTE_TEST_VERSION_CODE` | The remote-test `versionCode`, above `defaultConfig` and above every version already enrolled or published. Required when the channel is on. |

`verifyRemoteTestUpdateChannel` runs before every remoteTest build, including
its tests and lint. It fails the build loudly in these cases:

- only one of the URL and the key is set;
- the URL is not clean HTTPS;
- the key is not P-256;
- the channel is on without a signer pin, an explicit keystore or a versionCode;
- the keystore's certificate differs from the pin;
- an explicit keystore is missing (it is never generated);
- the versionCode override does not rise above the source `versionCode`.

With neither URL nor key set, the APK is channel-disabled, exactly as before.

### What the real channel key needs

The metadata key is **not** in this repository and was not generated with this
change. The owner decides where it is held. The code requires:

- EC P-256 (`prime256v1`, `secp256r1`) signing `SHA256withECDSA`. The client
  (`UpdateEnvelopeVerifier.requireP256PublicKey`), the build gate and
  `publish_update.py` all refuse other curves.
- A private key in PEM, optionally encrypted. `publish_update.py` reads it
  through OpenSSL and its passphrase only through `--key-passphrase-env`.
- Use a separate key for this channel, not the pilot or production metadata key
  and not an APK-signing key. Then a leak of the lab key cannot sign pilot or
  production manifests.
- Store it offline with an encrypted backup. Losing it does not brick tablets,
  but they can then never update again until they are re-enrolled.

Generate it outside the repository with the commands under
[Build configuration](#build-configuration). The public key (Base64 DER) goes into
`deviceGuardRemoteTestUpdatePublicKey`. Its SHA-256 (`openssl pkey -pubout
-outform DER | sha256sum`) is the `--expected-metadata-key-sha256` given at
publish time.

### The signer is fleet-critical

Android installs an update in place only under the signer of the installed APK.
The client also refuses any other signer (`apk-signer-mismatch`). By default the
remote-test keystore is `.gradle/device-guard-remote-test.p12` **in the checkout
that builds**, created on first use. A fresh clone or another computer silently
makes a new one. Therefore, for any APK built with the channel:

1. Copy the keystore that signs the enrolment APK to a durable place outside
   the checkout, and back it up. The store password is `android` and the alias is
   `remote-test`. It is a lab key, but losing it means re-enrolling every tablet.
2. Build with `deviceGuardRemoteTestKeystore` pointing at it, and pin its
   certificate with `deviceGuardRemoteTestApkSignerSha256`:

   ```bash
   keytool -exportcert -alias remote-test -storepass android \
     -keystore /secure/lab/device-guard-remote-test.p12 | sha256sum
   ```

   On Windows, read the `SHA256:` line of `keytool -list -v -alias remote-test
   -storepass android -keystore <path>` instead. Colons and case do not matter.
3. Every later update uses the same keystore and pin. The applicationId stays
   `…deviceguard.remotetest`: `applicationIdSuffix` is fixed in
   `app/build.gradle.kts`, and `publish_update.py --remote-test` refuses any
   other package.

The Device Guard fleet policy push also pins this signer
(`--expected-signer-sha256`), so it must not change.

### Build an enrolment or update APK

```bash
export DEVICE_GUARD_REMOTE_TEST_UPDATE_MANIFEST_URL=https://DEVICE_HOST/updates/remotetest/manifest.json
export DEVICE_GUARD_REMOTE_TEST_UPDATE_PUBLIC_KEY="$(cat /secure/lab/remotetest-update.pub.b64)"
export DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256=<64 hex digits>
export DEVICE_GUARD_REMOTE_TEST_KEYSTORE=/secure/lab/device-guard-remote-test.p12
# Above the source versionCode and every remote-test version already enrolled or published.
export DEVICE_GUARD_REMOTE_TEST_VERSION_CODE=28
./gradlew --no-daemon clean assembleRemoteTest
```

`DEVICE_HOST` is the fleet's public device API host: the one tablets already
sync with, behind the Cloudflare Tunnel. Then prove that the APK carries the
channel you meant:

```bash
python3 tools/verify_pilot_apk.py \
  --apk app/build/outputs/apk/remoteTest/app-remoteTest.apk \
  --expected-package il.co.shalommaman.deviceguard.remotetest \
  --expected-version-code 28 --expected-version-name 0.7.5 \
  --expected-signer-sha256 <signer sha256> \
  --expected-manifest-url https://DEVICE_HOST/updates/remotetest/manifest.json \
  --expected-public-key-file /secure/lab/remotetest-update.pub.pem \
  --expected-public-key-sha256 <metadata key sha256>
```

`tools/remote_test_channel_check.py` runs the whole switch end to end with
throwaway keys: every refusal above, a debug build that ignores the settings, a
complete build, a signed manifest and its binding.

### Host the channel

The file host is not trusted. The manifest signature, the hash and the signer
checks protect the tablets. The host only has to be reachable over HTTPS, without
interactive login. Plan:

```text
https://DEVICE_HOST/updates/remotetest/manifest.json          # replaced atomically
https://DEVICE_HOST/updates/remotetest/apk/device-guard-remotetest-<versionName>-<versionCode>.apk   # immutable
```

On the Linux server host behind the Cloudflare Tunnel (see the deploy docs of
the server repository, `device-guard-test-server`, for the tunnel and units):

- Keep a root-owned directory such as `/var/lib/device-guard/updates/remotetest/`
  with `manifest.json` and `apk/`. Serve it read-only by a static file server
  bound to `127.0.0.1` on its own port. Do not serve it through the Device Guard
  server process.
- Add one tunnel ingress rule for the device host, before the catch-all 404,
  limited to `^/updates/remotetest/(manifest\.json|apk/[A-Za-z0-9._-]+\.apk)$`.
  Every other path keeps failing at the edge. The tunnel must stay locally
  managed, or the path allowlist is ignored.
- Never put this path behind Cloudflare Access: tablets carry no Access token.
  Bypass the cache for `manifest.json`, or keep its edge TTL at a few minutes, so
  a replaced manifest is seen. APKs are immutable and may be cached.
- One host is a single point of failure for updates (the C1 server failover does
  not cover this URL). When it is down, tablets just skip the check and retry the
  next day. Protection is never weakened.

### Publish an update

1. Build N+1 as above, with the same keystore and pin and a higher
   `DEVICE_GUARD_REMOTE_TEST_VERSION_CODE`, and verify it.
2. Upload the APK first, under a new immutable name in `apk/`. Never overwrite or
   delete an APK that a published manifest still names.
3. Sign the manifest. `--remote-test` replaces the release hardening check, which
   refuses lab APKs by design. Instead it requires the `.remotetest` package, a
   non-debuggable APK, and an embedded channel whose key is exactly the approved
   metadata key. An update without a working channel would strand every tablet
   that installs it.

   ```bash
   python3 tools/publish_update.py --remote-test \
     --apk app/build/outputs/apk/remoteTest/app-remoteTest.apk \
     --apk-url https://DEVICE_HOST/updates/remotetest/apk/device-guard-remotetest-0.7.5-28.apk \
     --expected-package il.co.shalommaman.deviceguard.remotetest \
     --expected-signer-sha256 <signer sha256> \
     --private-key /secure/offline/remotetest-update-ec.pem \
     --expected-metadata-key-sha256 <metadata key sha256> \
     --key-passphrase-env DEVICE_GUARD_REMOTE_TEST_UPDATE_KEY_PASSWORD \
     --previous-manifest /secure/releases/remotetest-manifest-current.json \
     --output /secure/releases/remotetest-manifest.json
   ```

   `--previous-manifest` is the `manifest.json` devices read now. The publisher
   refuses an APK whose versionCode is not above it, because devices would
   ignore that APK. The one exception is a renewal of exactly the same APK (see
   Expiry). Pass `--first-release` instead only for the first manifest
   of the channel.

4. Bind APK, channel and manifest: rerun the `verify_pilot_apk.py` command above
   with `--manifest /secure/releases/remotetest-manifest.json --expected-apk-url
   <the APK URL>`.
5. Replace `manifest.json` atomically: upload to a temporary name in the same
   directory, then `mv` it over the old one. Read it back through the public URL.
6. Tablets check once a day. For an immediate check, use adb (procedure 8 in
   the [runbook](RUNBOOK.md)). Remote-managed tablets show the remote status
   screen, not the local console.

**Rings.** Remote-enrolled tablets are always in the `general` ring. The QR
refuses `--update-ring` and `--update-delay-hours` with remote enrolment, and the
fleet policy has no ring setting (`classroom.updateRing` exists only in the local
policy document). So a remote-test version installs no earlier than 24 hours after
the manifest's `issuedAt`. A forced check before then reports it as `DEFERRED`. Plan
for that day. A re-signed (renewed) manifest keeps the earliest `issuedAt` the
tablet saw, so renewing does not restart the wait.

**Scheduling.** Remote-managed tablets schedule the daily check themselves: at
remote provisioning, at every boot, after a package replacement and with every
remote sync. They do not depend on the console being opened. A build without a
channel cancels these jobs instead.

**Install restriction.** The fleet-policy control `app_stores_and_installers`
(`DISALLOW_INSTALL_APPS`) also stops the device owner from installing, so it
blocks every self-update. It is opt-in and off by default. If a fleet policy turns
it on, update with the three-step path in
[remote-management.md, section 10](remote-management.md): sign a policy that turns
it off, let the update install, then sign the next policy that turns it back on.

**Expiry.** A manifest is valid for 30 days by default and at most 91. Re-sign
the current one before it expires (`tools/check_metadata_expiry.py --manifest
<file>`). Run the same command with the same APK and `--apk-url`, and pass the
current manifest as `--previous-manifest`. The publisher accepts an equal
versionCode only as a renewal of exactly the published APK: same hash, size and
URL. An expired manifest installs nothing, but it does no harm.

### Roll back

A downgrade is impossible by design: Android refuses a lower `versionCode`, and the
tablet's replay floor refuses older manifests.

1. **Stop the spread:** put the previous `manifest.json` back. Tablets that have
   not updated yet see no newer version. Tablets that already updated ignore it.
2. **Roll forward:** build the last good code with a versionCode above the bad
   one (`DEVICE_GUARD_REMOTE_TEST_VERSION_CODE`), with the same keystore, pin and
   channel, and publish it as above.
3. If a tablet can no longer update itself, install the fixed, higher APK over adb
   (`adb install -r`). It must have the same signer. Without adb, the remaining
   path is a factory reset.

Before re-enrolling a fleet on a new channel, enrol one tablet and push one real
N→N+1 update to it. Then confirm `update.installed` in the audit log and the new
version in the health report. As with the pilot, this repository cannot prove the
on-device half.
