# Application ID migration: `com.example.lockdowndpc` → `il.co.shalommaman.deviceguard`

Maakeh used the Android template ID `com.example.lockdowndpc` until 0.6.0.
Play Protect flags `com.example.*` packages, and the ID could not stay once a
whole class is enrolled, because changing it later means re-enrolling every
tablet. From this change on, **every build** (debug, ordinary release, the
pilot channel and production) has the application ID
`il.co.shalommaman.deviceguard`. That is the ID that
[`production-release.md`](production-release.md) already reserved.

## What changed and what did not

| | Before | Now |
| --- | --- | --- |
| `applicationId` | `com.example.lockdowndpc` | `il.co.shalommaman.deviceguard` |
| Kotlin/Java `namespace` and source packages | `com.example.lockdowndpc` | unchanged |
| Device admin component | `com.example.lockdowndpc/com.example.lockdowndpc.admin.LockdownAdminReceiver` | `il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver` |
| Shell PIN provider authority | `com.example.lockdowndpc.shellpin` | `il.co.shalommaman.deviceguard.shellpin` |
| Remote-test lab package | `com.example.lockdowndpc.remotetest` | `il.co.shalommaman.deviceguard.remotetest` |
| `updates/pilot/channel.json` `packageName` | `com.example.lockdowndpc` | `il.co.shalommaman.deviceguard` |
| Pilot signer and metadata key | — | unchanged |
| Hardened production defaults | selected by the application ID | selected by `BuildConfig.PRODUCTION_PROFILE`, set only by `production.init.gradle.kts` |

The namespace stays as it is on purpose: it only names classes, and renaming
every source package would conflict with work in progress on other branches.
Because of that, the receiver class is **not** under the application ID. Always
write the component in full; the short `package/.admin.LockdownAdminReceiver`
form resolves to a class that does not exist.

The profile switch matters: earlier, the ID `il.co.shalommaman.deviceguard`
alone meant production, which turns `DISALLOW_DEBUGGING_FEATURES` on by
default. Pilot APKs now carry that ID too, so the ID alone no longer decides.
Every pilot-channel APK stays on the pilot profile and keeps ADB as the
break-glass path.

## Existing devices must be re-enrolled

Android treats a different application ID as a different application. A
device enrolled as `com.example.lockdowndpc`:

- **cannot be updated in place** to the new ID, by the signed update channel,
  `adb install -r`, or anything else;
- **cannot be migrated by the update channel.** The first envelope published
  for the new ID names `il.co.shalommaman.deviceguard`. A device on the old ID
  verifies the envelope, sees that the package differs from its own, and
  refuses it. This is correct fail-closed behaviour. It keeps running its
  installed build with its current policy and receives no further updates;
- keeps Device Owner bound to the old component. Installing the new APK
  beside it would give a second, unprivileged app.

To move such a device:

1. Write down its policy (allowed apps, kiosk profile, home filter) and make
   sure the administrator PIN or a current recovery code is at hand.
2. Factory reset it. On Samsung, first remove the Samsung and Google accounts
   so that factory reset protection does not lock it afterwards.
3. Enrol it again with the QR flow in
   [`provisioning.md`](provisioning.md#samsung-galaxy-tab-a11-whole-class-qr-enrolment),
   or with the ADB fallback using the new component.
4. Set the administrator PIN and restore the policy.

Only the pilot devices enrolled before this change are affected. The pilot
was a small number of hand-enrolled units, so there is no automated
migration.

## Update channel behaviour across the change

`tools/plan_pilot_release.py` normally requires the candidate APK, the
channel record and the currently published envelope to name the same package.
It accepts a single exception: when the current envelope still names a
retired ID (`RETIRED_PILOT_PACKAGES`, currently only
`com.example.lockdowndpc`) and the candidate uses the channel's new ID. The
plan then reports `identity_reset=true`, and `publish-pilot-release`:

- still signs and verifies the new envelope and APK exactly as before, and
  still requires a `versionCode` above the last published one;
- skips the offline *in-place* update rehearsal, because there is no in-place
  update between two different applications, and uploads an
  `update-drill.json` record that says `"result": "identity-reset"` and
  `"inPlaceUpdate": false`;
- emits a workflow warning naming both IDs.

From the next release on, the envelope and the candidate share the new ID,
and the ordinary in-place rehearsal applies again. There is no way back: a
retired ID can never be the candidate.

`updates/pilot/latest.json` keeps describing the last `com.example.lockdowndpc`
release until the first new-ID release is published. Until then, a freshly
QR-enrolled device sees an envelope for another package and simply does not
update.
