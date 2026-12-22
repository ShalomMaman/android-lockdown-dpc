# Device Owner provisioning

Maakeh only enforces policy when Android has made it the **Device Owner**.
Every restriction, the kiosk profiles and the signed self-update path check
`isDeviceOwnerApp` first and refuse to act otherwise, so provisioning is the
first operation of a deployment and the one that cannot be repaired remotely.

This runbook is the repeatable replacement for the single documented pilot
command. It covers building a verified provisioning payload, the QR flow on the
setup wizard, the ADB fallback, partial failures, proof that ownership actually
took effect, and recovery from a device enrolled with the wrong identity.

> **Rehearsal status.** The payload builder and its refusals are covered by JVM
> unit tests. The QR enrolment flow itself has **not** been rehearsed on any OEM
> hardware family. Ad-hoc ADB pilot enrolments have been performed, but no
> runbook-qualified OEM record has been completed. Treat every device-side step
> below as a procedure to be validated on the first unit of each model, not as
> verified behaviour. Issue #28 stays open until at least one QR enrolment has
> been completed end to end on target hardware.

## When Device Owner can be set at all

Android accepts a device owner only on a device that has **no user accounts and
no other device or profile owner**, which in practice means immediately after a
factory reset and before the setup wizard finishes. There is no supported way to
promote an ordinary installation on a device already in use.

Three consequences shape everything below:

- Enrolment is destructive. Plan it before the device holds any customer data.
- A device that fails halfway must be factory reset again rather than patched.
- The `afw#` Google Play enrolment token does not apply: Maakeh is
  distributed as a self-hosted APK, not through managed Google Play.

Maakeh requires Android 8.0 (API 26) or newer.

## The identity being provisioned

Every build has the application ID `il.co.shalommaman.deviceguard`: debug and
ordinary release builds, every published `pilot-v*` APK, and production builds.
It replaced the template ID `com.example.lockdowndpc`; a device enrolled under
the old ID cannot be updated to the new one and must be re-enrolled (see
[`app-id-migration.md`](app-id-migration.md)).

| Build | How it is built | Application ID | Provisioning component |
| --- | --- | --- | --- |
| Pilot / development | `./gradlew assembleRelease`, `-I gradle/pilot-update.init.gradle.kts`, or the `publish-pilot-release` workflow | `il.co.shalommaman.deviceguard` | `il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver` |
| Production (not published yet) | only with `-I gradle/production.init.gradle.kts` | `il.co.shalommaman.deviceguard` | same |
| Remote-test lab build | `./gradlew assembleRemoteTest` (lab signer; update channel only with the `deviceGuardRemoteTest*` settings) | `il.co.shalommaman.deviceguard.remotetest` | `il.co.shalommaman.deviceguard.remotetest/com.example.lockdowndpc.admin.LockdownAdminReceiver` |
| Retired (0.6.0 and earlier) | — | `com.example.lockdowndpc` | `com.example.lockdowndpc/com.example.lockdowndpc.admin.LockdownAdminReceiver` |

Pilot and production differ by signing certificate and by
`BuildConfig.PRODUCTION_PROFILE`, not by ID. Check what is installed with
`adb shell pm list packages | grep -E 'lockdowndpc|deviceguard'` if unsure.
The remote-test build is a separate app with its own signer. It can never
update to or from the others.

**Remote-test tablets that must be updatable.** A remote-test tablet takes
over-the-air updates only if the APK in its QR was built with the remote-test
update channel, and with the durable keystore and signer pin that every later
update will use. See
[secure-updates.md, Remote-test channel](secure-updates.md#remote-test-channel).
Otherwise every fix needs a factory reset. Remote enrolment cannot choose an
update ring: the QR refuses `--update-ring` and `--update-delay-hours` with
remote enrolment, so these tablets stay in the `general` ring. They install a
version 24 hours after its manifest was signed.

The source namespace stays `com.example.lockdowndpc` while the application ID
differs, so the receiver class lives in a **different package name from the
application ID**. The abbreviated `package/.Class` form would resolve to
`il.co.shalommaman.deviceguard.admin.LockdownAdminReceiver`, which does not
exist, and provisioning would fail after the wizard has already wiped the
device. `tools/provisioning_payload.py` refuses the abbreviated form for this
reason. Always write the component in full.

## Build the provisioning payload

`tools/provisioning_payload.py` produces the JSON object that the setup wizard
reads. It derives nothing from trust: given the release APK it reads the package
with `aapt2`, checks the signing certificate with `apksigner`, and refuses to
write anything if either disagrees with the operator's input.

```bash
python3 tools/provisioning_payload.py \
  --apk /secure/releases/device-guard-pilot-v0.6.1.apk \
  --admin-component il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver \
  --download-location https://updates.example.test/device-guard-pilot-v0.6.1.apk \
  --signer-sha256 25507e47f49cbacc8cad66ee4967b2bae3f22bbd26fbb4587e9326626669014b \
  --locale iw_IL \
  --time-zone Asia/Jerusalem \
  --output /secure/provisioning/device-guard-payload.json
```

For a published pilot release, `--pilot-channel` takes the component and the
signer from `updates/pilot/channel.json` (the record the signed update channel
trusts), and `--github-release` points the download location at that
release's APK asset:

```bash
python3 tools/provisioning_payload.py \
  --pilot-channel --github-release pilot-v0.6.1 \
  --apk /secure/releases/device-guard-pilot-v0.6.1.apk \
  --locale iw_IL --time-zone Asia/Jerusalem \
  --output /secure/provisioning/class.json
```

`android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM` is the
SHA-256 of the APK **signing certificate**, written as unpadded base64url. The
tool converts the hex fingerprint from `channel.json` or `apksigner` into that
form.

The tool prints a JSON summary containing the resolved component, the package
read from the APK, the signature checksum in the web-safe Base64 form Android
requires, the payload size, and the exact offline QR commands. It exits non-zero
with an actionable message on every validation failure and writes no partial
output.

What it refuses:

- a download location that is not clean HTTPS, or that carries credentials or a
  fragment — the wizard fetches it before any policy, VPN or trust store exists
  on the device;
- an empty, single-part or abbreviated administrator component;
- a signer value that is not a 32-byte SHA-256 digest in hexadecimal or Base64;
- an APK whose package differs from the component's package, or whose signing
  certificate differs from `--signer-sha256`;
- a payload above 1800 bytes, which produces a QR symbol that is unreliable to
  scan from a printed sheet;
- an admin-extras key that looks like a credential (`pin`, `password`,
  `recovery`, `token`, …), because a provisioning QR is printed, photographed
  and forwarded.

If the Android SDK build tools are unavailable the tool stops and names the
degraded option rather than emitting an unchecked payload. `--skip-apk-verification`
then produces a payload whose package and signer are **unverified operator
input**; the summary records `"apkVerification": "skipped-by-operator"` and a
warning is printed on stderr. Only use it to prepare a payload away from the
release artifact, and re-run the verified command before enrolling a device.

### Optional provisioning Wi-Fi

The wizard needs network access before the DPC exists. Cabled Ethernet or a
manually joined network is preferred. When the payload must carry the network:

```bash
python3 tools/provisioning_payload.py \
  ... \
  --wifi-ssid School-Enrolment \
  --wifi-security-type WPA \
  --wifi-password-prompt
```

`--wifi-password-prompt` asks for the passphrase on the terminal without echo.
For scripted use, `--wifi-password-env NAME` reads it from an environment
variable your secret manager filled instead. The passphrase is never accepted
as an argument, never echoed and never written to any file except the
payload, but it is
necessarily written into the payload, because Android reads it from there. The
tool therefore writes that file with owner-only permissions and reports
`"wifiPasswordEmbedded": true`. **The payload file and any QR image made from it
are credentials.** Store them like a key, hand them out per enrolment session,
and destroy them afterwards. WEP and enterprise EAP networks are refused: WEP is
broken, and EAP needs identity and certificate extras this tool does not model.

The tool also refuses to write inside this repository. A provisioning payload is
never committed.

#### The network stays saved after setup

Android joins the network from the `PROVISIONING_WIFI_*` extras during setup and
does not pass them on to the DPC. The network it saved belongs to the setup
component that saved it, and Android deletes an app's saved networks when the app
is hidden, disabled or removed (`WifiServiceImpl` drops them with the package). A
tablet could therefore finish setup and have no Wi-Fi, even after a reboot.

So the tool repeats the network in the admin extras as `dg.wifi.ssid`,
`dg.wifi.type` (`NONE` or `WPA`), `dg.wifi.hidden` and `dg.wifi.key` (the
passphrase), and the DPC saves it as **its own** network in
`PolicyComplianceActivity`, before the first policy pass:

- `WifiManager.addNetwork` as Device Owner, then `enableNetwork` for auto-join.
  It persists across reboots like any saved network.
  If the add lands on a configuration another app created (the setup wizard's),
  or one whose creator the DPC cannot prove, the DPC **never removes it**: it keeps
  it as it is, enables it, and reports the warning `wifi:owned-elsewhere`. The
  setup wizard then stays visible so Android does not delete it. See
  [Another app's network is never removed](#another-apps-network-is-never-removed).
- It works while the kiosk holds `DISALLOW_CONFIG_WIFI`: the platform refuses that
  restriction only to non-admin apps.
- The DPC reads the network back by SSID (Android 12 and later:
  `getCallerConfiguredNetworks`, which needs no location access; Android 8–11 can
  report it as unverified). Every policy pass reads it back again, and the health
  report lists each saved network as saved, unverified, missing or failed.
- The passphrase is never stored by the DPC, logged, audited, reported or returned
  by a shell method. The DPC's working copy is a `char[]` that is wiped once the
  network is saved. That is best effort: the provisioning intent's extras and the
  `WifiConfiguration` Android requires hold it as immutable strings until the
  runtime frees them. The one persistent copy is Android's own Wi-Fi store. A network that
  later disappears is therefore reported `missing` until you send the passphrase
  again (a policy document's `wifi.networks`, or a `wifi_settings` maintenance
  window).
- Malformed `dg.wifi.*` extras stop setup with
  `wifi-provisioning-extras-invalid:<reason>` (for example `security-unsupported`
  for WEP or EAP). A platform that refuses to save a valid network does not stop
  setup: the tablet keeps the network it joined, and health reports the failure.

Carrying the passphrase a second time adds no new place it is written: it is the
same owner-only payload file and the same QR code, which are credentials either
way, and `--admin-extra` cannot set `dg.wifi.*`. `--wifi-setup-only` leaves the
network out of the admin extras when it is meant only for enrolment. The summary
reports `"wifiPersisted": true|false`. The passphrase must be printable ASCII
(8–63 characters) or a 64-digit hexadecimal PSK, which is what Android accepts.

The setup wizard (`com.google.android.setupwizard`, "Android Setup") is a kiosk
escape surface, but a policy pass leaves it exactly as it is until Android reports
setup complete (`user_setup_complete`); a content-triggered job runs one pass when
that value changes, so the wizard is hidden as soon as setup ends. Hiding it while
setup still waits on the compliance step killed the wizard ("Android Setup keeps stopping" when it was later
shown again) and deleted the network it had saved. After setup, it is hidden only
when that cannot delete a saved network
([Setup packages that own a network stay visible](#setup-packages-that-own-a-network-stay-visible)).

### Factory reset protection accounts

`--frp-account <id>` (repeatable, up to 10) names the Google accounts that may
finish setup after a reset from recovery mode. Use the numeric account ID:
the `people/<id>` value from the Google People API (`people/me` for your own
account). E-mail addresses are refused. The IDs travel as one
`dg.frp.accounts` admin extra. On local provisioning Maakeh stores them, and
the first policy pass applies them with
`DevicePolicyManager.setFactoryResetProtectionPolicy` and reads them back
([kiosk mode](kiosk-mode.md#reset-safe-boot-and-debugging-in-the-student-kiosk)).
The option is refused together with the remote enrolment options: v1 fleet
policies do not carry accounts. An account ID is not a credential, but keep
the payload private as usual.

**Accounts from the QR code are not applied until someone confirms them.**
Maakeh stores them as *waiting for confirmation*. A wrong but well-formed ID
(one mistyped digit) would otherwise lock the owner out after the next reset
from recovery mode. Confirm, change or clear them in the console: **System
policy → Factory reset protection**. The confirmation screen repeats every ID,
and only that exact list can be confirmed. A local administrator session is
required (`AuthorizedPolicyWriter.confirmFactoryResetProtectionAccounts` and
`setFactoryResetProtectionAccounts`, where an empty list clears).

To recover from a lost Google account, replace the list in the console before
any reset. The next policy pass writes the new list and reads it back.

The same can be done over ADB through the PIN-guarded shell bridge
(`content://<applicationId>.shellkiosk`, with `$uri` and `$pin` set up as in
[the PowerShell example](#example-the-two-school-sites-from-powershell)). It
calls the same two writer entry points, and each change runs a verified
policy pass before the call returns (`verified=true|false|timeout|paused`).

Show the stored list, whether it is confirmed, and what the device reports. No
PIN is needed, because the IDs are not secrets:

```powershell
adb shell content call --uri $uri --method frp-status
```

Confirm the IDs that arrived in the QR code by repeating them exactly:

```powershell
adb shell content call --uri $uri --method frp-confirm --extra "pin:s:$pin" --extra "accounts:s:<id1>,<id2>"
```

Replace the list. Type it twice: both copies must name the same IDs, which is
the shell's equivalent of the console's confirmation screen. A mismatch or an
invalid ID is refused before the PIN is checked, so it costs no attempt.

```powershell
adb shell content call --uri $uri --method frp-set --extra "pin:s:$pin" --extra "accounts:s:<id1>,<id2>" --extra "confirm-accounts:s:<id1>,<id2>"
```

Remove the owner accounts:

```powershell
adb shell content call --uri $uri --method frp-set --extra "pin:s:$pin" --extra clear:b:true
```

A device later moved to remote management keeps whatever FRP it has. Remote
passes do not touch it, because v1 fleet policies carry no accounts.

### OS update window

`--update-window HH:MM-HH:MM` (24-hour, local time, may cross midnight) sets
the daily window in which Android installs operating-system updates. It
travels as the `dg.update.window` admin extra. Without it the device uses
**02:00–04:00**. Every local policy pass applies the window with
`setSystemUpdatePolicy(createWindowedInstallPolicy(...))` and reads it back.
A mismatch makes the pass unverified and is audited as
`policy.update.window.unverified`. A local administrator can change the
window later through `AuthorizedPolicyWriter.setSystemUpdateWindow`, which
the console and the authenticated ADB path use.

The health report has a **System updates** section:
- the install window, and whether it was verified;
- whether an OTA is waiting (`getPendingSystemUpdate`), when it arrived, and
  whether it is a security patch.

The export carries the same facts under the `system-update.*` keys. Like
`--frp-account`, this option is refused together with the remote options.

### Classroom switches

Each switch has a default, can be changed in the console (**Classroom
settings**, behind the administrator PIN), in the local policy document
(`classroom`, see [below](#the-local-policy-document)) and in the QR code as a
`dg.class.*` admin extra. A malformed extra is ignored and audited as
`policy.classroom.provisioning.invalid`; provisioning still completes with the
default.

| Option | Admin extra | Default | Meaning |
| --- | --- | --- | --- |
| `--device-name NAME` | `dg.class.name` | none | The tablet's name, at most 40 Unicode code points, such as `כיתה ג' – טאבלט 5`. Shown in the console header, the health report, the remote status screen and the shell `status` output (`device-name`, `device-name-b64`). |
| `--session-reset off\|button\|nightly\|both` | `dg.class.reset` | `both` | When the kiosk forgets the last student: the cookies (every site sign-in), web storage, HTTP cache and saved HTTP authentication of the kiosk WebView, and the remembered tile. |
| `--session-reset-time HH:MM` | `dg.class.reset.time` | `02:30` | Local time of the nightly clear. |
| `--school-hours "DAYS HH:MM-HH:MM"` or `off` | `dg.class.hours` | off (`sun-fri 07:30-16:00` when turned on) | Outside these hours a site kiosk rests. Days are `sun` … `sat`, as a list or a forward range (`sun-fri`, `sun,tue-thu`); the tool sends the device a plain list. Closing must be after opening on the same day. |
| `--school-hours-zone ZONE` | `dg.class.hours.zone` | `Asia/Jerusalem` | Time zone of the school hours. |
| `--update-ring pilot\|general` | `dg.class.update.ring` | `general` | Staged updates on the signed update channel: `pilot` installs a verified update at once, `general` waits. See [secure-updates.md](secure-updates.md#staged-updates-pilot-and-general-rings). |
| `--update-delay-hours N` | `dg.class.update.delay` | `24` | How long a `general` tablet waits after the update's signed `issuedAt` (0–336). |

The device and the QR tool use Unicode 15.0 to validate names. They trim outer
space separators and refuse controls, line and paragraph separators, format
characters (including bidirectional controls), surrogate code points,
unassigned code points and private-use code points. Zero-width joiner (U+200D)
and zero-width non-joiner (U+200C) are allowed for emoji and text shaping.
Hangul fillers U+115F, U+1160, U+3164 and U+FFA0 are refused.
If a stored name contains a character that is now forbidden, it reads back as empty.

**School hours.** While they are on and the time is outside them, a site
kiosk (single or multi-site) shows a calm "הטאבלט במנוחה" (the tablet is
resting) screen with the next opening time instead of its sites and app
tiles, and on Android 9 and later the screen turns off after 30 seconds (the
previous timeout is remembered and put back when the kiosk opens). The kiosk
checks every 10 seconds while it is on screen and again whenever it comes
forward. An administrator opens it early from **Classroom settings** ("Open
the sites now for one hour", behind the PIN); the resting screen's
"Administrator: open for now" link opens the console for that. The opening
ends by itself after an hour, or with "Close the sites again now". A
single-app kiosk is not affected: its pinned app runs on its own.

An app tile that is open at closing time is closed then: an alarm at each
opening, closing and end of an opening takes the app tiles out of lock task,
checks that they are gone, and brings the resting screen to the front; the
tiles come back at opening time. The alarm is exact when Android allows exact
alarms (always before Android 12; on Android 14 and later only after **Alarms
and reminders** is allowed for Device Guard in Settings). Otherwise Android may
deliver it several minutes late, and the kiosk status readback says so
(`kiosk-school-hours:alarm-inexact`). The permission is checked again on every
policy pass and kiosk restore, because Android cancels an exact alarm without
telling the app when the permission is taken away.

A closing counts as done only when the lock task allowlist reads back exactly
as written and the kiosk shows its resting (or safe error) screen in front,
with nothing over it: a dialog that was open at closing time (such as the End
lesson confirmation) is dismissed, and a dialog or window opened over the
resting screen afterwards keeps the closing unconfirmed until it is gone. A
screen that is off does not count: when lock task already holds Device Guard
alone the kiosk does not wake it, but the confirmation stays pending until the
screen comes on and shows the resting screen. Until then the status readback
shows `kiosk-school-hours:close-host-unconfirmed` (or `close-unverified`,
`open-unverified`, `open-withheld`, `readback-failed`) and the kiosk tries
again a minute later. An opening that the kiosk holds back because it is in
its safe error state (a configured app tile no longer passes the checks, for
example after an app update) shows `kiosk-school-hours:open-fault` followed by
the first reason, such as `open-fault:app:not-installed`; it is retried after
one minute, then less often, at most every 15 minutes, until an administrator
fixes the tiles. Openings and closings follow the wall clock across
daylight-saving changes: a start time that falls in the skipped hour opens when
the clock jumps, and one that falls in the repeated hour opens, closes and
reopens with the wall clock.

**Upgrade and provisioning defaults.** New local provisioning saves `both`
at 02:30 unless the provisioning payload supplies another value. Upgraded
tablets without a stored reset setting use `off`. A tablet set up with
`adb shell dpm set-device-owner` also starts with reset `off` because the
command does not send the provisioning-completed broadcast that saves the
default. Set the mode in **Classroom settings**. A stored mode and time
survive an upgrade.

**End lesson (סיום שיעור).** With `button` or `both`, the tiles screen shows
an "End lesson" button below the tiles; a kiosk without a tiles screen (one
site) shows a small "End lesson" pill in the bottom corner instead. A tap only
says "press and hold"; a long press asks for a confirmation. Confirming closes
the page and shows the tiles before clearing its data, including a tile to
reopen the site in one-site mode. It needs no PIN,
on purpose: the clear only removes data, opens nothing and changes no policy,
so the worst a student can do with it is sign the class out, and the long
press plus the confirmation make that deliberate rather than accidental. A
PIN would put the administrator code in front of every teacher at the end of
every lesson. The console's **Classroom settings** also has "End the lesson
now", behind the PIN.

**Nightly.** With `nightly` or `both`, an inexact `AlarmManager` alarm runs the
same clear at the configured time (no exact-alarm permission needed). The
default 02:30 sits inside the default OS update window (02:00–04:00); the
clear respects it: it only deletes WebView data, starts no activity, holds no
wake lock, never reboots and does not touch the system update policy, so an
OTA in the window is neither delayed nor interrupted. If the tablet was off
or rebooted (an OTA) before the clear ran, the boot catch-up attempts it.
Replacing the app also checks for a missed or pending clear. A live kiosk
closes its WebView and returns to the tiles before the clear starts, even
while the kiosk is in the background. If a clear fails or is interrupted,
the sites stay closed until a retry succeeds. The retry starts at two
minutes and backs off to 15 minutes between attempts. Android may delay
these inexact alarms. Opening the kiosk or console also checks for a pending
clear after a process restart, such as after a WebView update. The audit
log records successful clears as `kiosk.session.cleared` and failures as
`kiosk.session.clear.failed`, with the trigger.

For a whole class, `--name-prefix PREFIX` numbers the tablets: `--count N`
writes `payload-1.json` … `payload-N.json` into a new `--output` directory,
each named `PREFIX1` … `PREFIXN`; with an enrolment ticket file each ticket
line gets the next number. Keep a trailing space in the prefix if you want one
(`--name-prefix "כיתה ג' – טאבלט "`). The remote options also accept the tablet's
name. The device saves it after storing the remote enrolment configuration.

The name is free text, so the health **export** never carries it; the local
report shows it as its first line.

### Defaults this tool chooses, and why

- `PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED` defaults to **true**. Letting
  provisioning disable system applications can remove the OEM dialer, settings
  or WebView provider and leave an unusable handset. Maakeh controls
  applications through verified policy instead.
- `PROVISIONING_SKIP_ENCRYPTION` defaults to **false**. Storage encryption stays
  on unless an operator asks for the opposite in writing.
- `PROVISIONING_SKIP_USER_CONSENT` is never emitted. It applies to test-only
  builds, and a silent enrolment is not a property this project claims.
- The signature checksum is the SHA-256 of the **signing certificate**, not of
  the APK file, so one printed QR survives a rebuild of the same version and
  every future release signed with the same key. The download URL still has to
  point at a current APK.

## Turn the payload into a QR code, offline

The fastest path is `--qr-png`, which renders the exact payload bytes with the
established [segno](https://github.com/heuer/segno) encoder (BSD-3-Clause,
pinned with its hash in `tools/requirements-provisioning.txt`) and then reads
the image back:

```bash
python3 -m pip install --require-hashes -r tools/requirements-provisioning.txt
python3 tools/provisioning_payload.py ... \
  --output /secure/provisioning/class.json \
  --qr-png /secure/provisioning/class.png
```

The summary reports `"qrReadback": "verified"` when an offline decoder
(`zbarimg`, or the `zxing-cpp` and `Pillow` packages) reproduced the payload.
It reports `"not-verified"` with a warning when none is installed; then scan
the PNG once with a phone and compare before enrolling a class. This project
still implements no QR encoder of its own: a silently malformed symbol would
only be discovered on a wiped device in front of a class.

Without Python packages, use an established offline encoder and read the
symbol back:

```bash
# Encode. -8 forces byte mode; the payload file has no trailing newline.
qrencode -8 -l M -s 8 -m 4 \
  -o /secure/provisioning/device-guard-payload.png \
  -r /secure/provisioning/device-guard-payload.json

# Decode the produced image and prove it matches, byte for byte after parsing.
zbarimg --raw --quiet /secure/provisioning/device-guard-payload.png \
  > /secure/provisioning/decoded.json

python3 - <<'PY'
import json, sys
original = json.load(open("/secure/provisioning/device-guard-payload.json"))
decoded = json.load(open("/secure/provisioning/decoded.json"))
sys.exit(0 if original == decoded else "QR does not reproduce the payload")
PY
```

`qrencode` and `zbarimg` are offline tools (`qrencode` / `zbar-tools` on Debian,
`qrencode` / `zbar` in Homebrew). Never paste a provisioning payload into an
online QR generator: it identifies your fleet, and it may contain a Wi-Fi
passphrase.

Print at a size that scans from roughly 15–20 cm with the module edges intact,
and keep the quiet zone (`-m 4`) around the symbol.

## Initial kiosk profile in the QR code

`--kiosk-policy FILE` puts a kiosk profile into the payload's admin-extras
bundle, so a tablet goes from factory reset straight to a locked kiosk with no
console step:

```json
{
  "mode": "MULTI_SITE",
  "sites": [
    {"label": "מתמטיקה", "url": "https://math.example.org/class"},
    {"label": "קריאה", "url": "https://read.example.org/"}
  ],
  "extraOrigins": ["https://login.example.org"],
  "enter": true
}
```

`mode` is `SINGLE_SITE` (with `url`), `MULTI_SITE` (with 1–4 `sites`, up to
8 `extraOrigins` and up to 4 optional app tiles in `apps`, each
`{"package": "…", "label": "…"}` with an optional label, six tiles at most) or
`SINGLE_APP` (with `app`). A single-app target or an app tile must already be on
the factory-reset tablet (a preloaded app); otherwise setup stops with
`config-invalid:app:not-installed` and the tool prints a reminder. App tiles are
written as `dg.kiosk.app.N.package` / `dg.kiosk.app.N.label`. `enter` defaults to `true`, which locks the
kiosk at once; `false` only arms it. The tool writes the profile as `dg.kiosk.*`
string extras and refuses unknown fields, and plain `--admin-extra` cannot set
`dg.kiosk.*` keys.

On the device, `PolicyComplianceActivity` (`ADMIN_POLICY_COMPLIANCE`) reads the
bundle before its verified baseline pass. `KioskProvisioningExtras` parses it,
the console's own `KioskConfigValidator` checks it, and the profile is stored
as the kiosk state. The `provisioning-compliance` pass then enforces it like any
other kiosk state: lock task, HOME and escape surfaces. `PROFILE_PROVISIONING_COMPLETE`
is a fallback for platforms that skip the compliance step. The seed is written
once, only on a device that has no administrator PIN and no kiosk yet, so it
can never overwrite a device someone has administered. A malformed or unusable
profile (an unknown key, an `http://` site) stops setup with a code such as
`kiosk-provisioning-extras-invalid:unexpected-key`. The tablet must then be
reset and scanned with a corrected QR code. Test a new QR code on one tablet
before you enrol the class.

The admin extras are part of the printed QR code. Do not put anything private
in them.

## The whole local policy in the QR code

The one-page Hebrew walkthrough for a school class is
[הקמת כיתת טאבלטים](class-setup.he.md).

`--policy FILE` puts a whole [local policy document](#the-local-policy-document)
into the QR code, so one scan (plus Wi-Fi) configures the tablet completely: the
kiosk with its look, the app selection, the light filter, the system controls,
the OS update window, the console language and the owner's FRP accounts. It is
the same document `apply-policy` and `tools/dg.py apply` take, so the file you
enrol with is also the file you change the class with later.

Keep the file short. Everything you leave out keeps the device default. The tool
adds `schemaVersion: 1`, and locks a configured kiosk at once unless the file
says `"locked": false`. The school example is
[`docs/examples/school-class-policy.json`](examples/school-class-policy.json):

```json
{
  "kiosk": {
    "mode": "MULTI_SITE",
    "sites": [
      {"label": "מעקב למידה", "url": "https://maakav-lemida.com"},
      {"label": "קידום קריאה", "url": "https://kidumlemida.com"}
    ],
    "allowedOrigins": ["https://kvofzfquirmrvuvmyceu.supabase.co"]
  },
  "systemUpdateWindow": "02:00-04:00",
  "locale": "he"
}
```

```powershell
py tools\provisioning_payload.py --pilot-channel --github-release pilot-v0.6.1 --policy docs\examples\school-class-policy.json --wifi-ssid School --wifi-security-type WPA --wifi-password-prompt --locale iw_IL --time-zone Asia/Jerusalem --output $env:TEMP\class.json --qr-png $env:TEMP\class.png
```

The tool validates the file against `$defs/localPolicy` of the bundled contract
before it writes anything, and sends it as one `dg.policy` admin extra (base64url
of the compact JSON, at most 1200 characters, so the whole payload stays under 1800 bytes). `--policy` is the only source for
what it carries: it is refused together with `--kiosk-policy`, `--frp-account`,
`--update-window`, `--family-dns` and `--profile`, and with the remote enrolment
options.

On the device, `LocalPolicySeed` runs in `PolicyComplianceActivity` before the
kiosk seed and the verified provisioning pass. Its rules are the kiosk seed's:
once, only on a device with no administrator PIN and no kiosk, and the document
is checked in full with the console's rules (`LocalPolicyDocument.check`) before
anything is stored. Each section is then stored as its console writer stores it,
and audited; the provisioning pass enforces it all.

- FRP accounts from the QR code wait for confirmation, exactly like
  `--frp-account`. Write them as `"frp": {"accounts": ["<id>"], "confirmed": true}`:
  the QR code still stores them waiting, and applying the same file once over ADB
  (`tools/dg.py apply`) confirms them. The console can confirm them too.
- Five sections need a live device and are refused in a QR code, both by the tool
  and by the device: `homeFilter` (its CA and read-back), `builtInExemptions`,
  `schedule` (the clock lock), `apps.systemSelection` (the apps are not installed
  yet) and `protection: "paused"`. Apply them after enrolment.
- A refused or unusable document stops setup with a code such as
  `policy-provisioning-invalid:kiosk:site-url-invalid` or
  `policy-provisioning-unsupported:schedule`. Reset the tablet and scan a corrected
  QR code.
- The QR code never carries a PIN. Set it once from the computer after the scan
  with `tools/dg.py -s SERIAL set-pin`. The command reads the PIN from Windows
  Credential Manager or the macOS Keychain.

## Administrator PIN: set at the first administrator entry

The administrator PIN **never** travels in the QR code, in plaintext or in any
other form. The kiosk grammar has no PIN field, and the tool refuses
admin-extras keys that look like credentials. A hash would not help either: a
6–12 digit PIN can be brute-forced offline in seconds, and a class QR code is
printed, photographed and shared.

The design choice is **PIN at the first administrator entry**. This is the
console's existing behaviour: while no PIN exists, opening the console shows
PIN setup first. A one-time enrolment code was considered and not chosen. It
would need a new first-entry screen and a second secret to distribute, and it
would add little for a tablet that never leaves the operator's hands before
its PIN is set.

The consequence is a short window. Between the kiosk appearing and the PIN
being set, anyone who performs the
[administrator entry gesture](kiosk-mode.md#administrator-entry-from-inside-kiosk)
could choose the PIN. Close it at the enrolment table:

1. As soon as the kiosk appears, perform the administrator entry gesture.
2. Set the PIN (6–12 digits) and store the recovery code it shows in the
   school's password manager. Never write either one on the QR sheet.
3. Open the administrator entry once more and confirm the console now **asks
   for** the PIN instead of offering to set one. Only then hand the tablet out.

The tool prints a reminder whenever a payload carries a kiosk profile.

## Samsung Galaxy Tab A11: whole-class QR enrolment

Target: Galaxy Tab A11 (SM-X230, Wi-Fi), Android 16. One QR code enrols the
whole class. No computer, ADB or account workaround is needed at the tablet.

### Prepare once (operator computer)

1. Pick the published pilot release, for example `pilot-v0.6.1`, and download
   its `device-guard-pilot-v0.6.1.apk` asset to verify it.
2. Write the class kiosk profile (`kiosk.json`, see above).
3. Build the payload and the QR image. The Wi-Fi passphrase is asked for at the
   prompt, and nothing else stores it:

   ```bash
   python3 -m pip install --require-hashes -r tools/requirements-provisioning.txt
   python3 tools/provisioning_payload.py \
     --pilot-channel --github-release pilot-v0.6.1 \
     --apk ~/Downloads/device-guard-pilot-v0.6.1.apk \
     --kiosk-policy kiosk.json \
     --wifi-ssid School-Enrolment --wifi-security-type WPA --wifi-password-prompt \
     --locale iw_IL --time-zone Asia/Jerusalem \
     --output /secure/class/class.json --qr-png /secure/class/class.png
   ```

4. Print `class.png`, or show it on a second screen. Because it contains the
   Wi-Fi passphrase, treat the sheet as a key and shred it after the session.
5. The tablets download the APK from `github.com`, which redirects to
   `objects.githubusercontent.com`. Allow both on the enrolment network.

### Per tablet

1. **Remove the accounts before the reset.** Open Settings → Accounts and
   backup → Manage accounts. Remove the **Samsung account** (it asks for its
   password) and every Google account. Otherwise, factory reset protection
   (and Samsung's reactivation lock) asks for that account after the reset,
   and the tablet cannot be enrolled.
2. **Factory reset:** Settings → General management → Reset → Factory data
   reset.
3. **At the first welcome screen, tap the same empty spot six times.** The QR
   setup screen opens. Some builds ask for Wi-Fi or for the terms first; agree
   only to what the screen needs. Do not sign in to any account.
4. **Scan the class QR code.** The tablet joins the enrolment Wi-Fi, downloads
   Maakeh and checks its signing certificate against the QR code.
5. **Accept the management notice.** Then wait on the "Applying device policy"
   screen. If it shows a code (`MQ-…`) instead, note the code, tap Finish, and
   reset the tablet.
6. The wizard finishes and **the tablet opens straight into the kiosk**.
7. **Set the administrator PIN now**, as described in the previous section, and
   confirm the console asks for it.
8. Record the serial, the Android build, the time and the result. Never record
   the PIN, the recovery code or the Wi-Fi passphrase.

### Samsung-specific notes

- The hidden `com.samsung.android.mobileservice` account and the
  `pm uninstall --user 0` workaround in Runbook B **do not apply** here. After a
  factory reset no account exists, so QR provisioning needs no ADB, no USB
  debugging and no package removal. Those workarounds are only for ADB
  enrolment of a tablet that is already set up.
- The Samsung account must still be removed **before** the reset (step 1),
  because of reactivation lock and factory reset protection, not because of
  Device Owner.
- Keep `PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED` at its default `true`.
  Disabling system apps during provisioning can remove Samsung Keyboard or the
  WebView provider that the kiosk needs.
- If the six taps do nothing, you are not on the very first welcome screen, or
  setup has already started. Reset again.

## הרשמת כיתה שלמה בקוד QR ב־Samsung Galaxy Tab A11

<div dir="rtl">

יעד: Galaxy Tab A11 ‏(SM-X230, Wi‑Fi) עם Android 16. קוד QR אחד רושם את כל
הכיתה. ליד הטאבלט לא צריך מחשב, ADB או עקיפות של חשבונות.

### הכנה חד־פעמית (במחשב של המפעיל)

1. בוחרים גרסת פיילוט שפורסמה, למשל `pilot-v0.6.1`, ומורידים את הקובץ
   `device-guard-pilot-v0.6.1.apk` שלה לצורך אימות.
2. כותבים את פרופיל הקיוסק של הכיתה (`kiosk.json`, ראו למעלה).
3. בונים את המטען ואת תמונת ה־QR לפי הפקודה בגרסה האנגלית שלמעלה. סיסמת
   ה־Wi‑Fi נשאלת בהנחיה, ואף רכיב אחר לא שומר אותה.
4. מדפיסים את `class.png` או מציגים אותו במסך שני. התמונה מכילה את סיסמת
   ה־Wi‑Fi, לכן מתייחסים לדף כאל מפתח וגורסים אותו בסוף המפגש.
5. הטאבלטים מורידים את ה־APK מ־`github.com`, שמפנה אל
   `objects.githubusercontent.com`. יש לאפשר את שניהם ברשת ההרשמה.

### לכל טאבלט

1. **מסירים את החשבונות לפני האיפוס.** פותחים הגדרות ← חשבונות וגיבוי ←
   ניהול חשבונות. מסירים את **חשבון Samsung** (הוא מבקש את הסיסמה שלו) ואת
   כל חשבונות Google. אחרת הגנת האיפוס (ונעילת ההפעלה מחדש של Samsung) תבקש
   את החשבון אחרי האיפוס, ואי אפשר יהיה לרשום את הטאבלט.
2. **איפוס להגדרות היצרן:** הגדרות ← ניהול כללי ← איפוס ← איפוס נתוני
   היצרן.
3. **במסך הפתיחה הראשון מקישים שש פעמים על אותה נקודה ריקה.** נפתח מסך
   ההגדרה בקוד QR. בחלק מהגרסאות המכשיר מבקש קודם Wi‑Fi או אישור תנאים.
   מאשרים רק את מה שהמסך דורש. לא נכנסים לשום חשבון.
4. **סורקים את קוד ה־QR של הכיתה.** הטאבלט מתחבר ל־Wi‑Fi של ההרשמה, מוריד
   את מעקה ובודק את תעודת החתימה שלה מול הקוד.
5. **מאשרים את הודעת הניהול.** ממתינים במסך "מחיל מדיניות מכשיר". אם במקום
   זאת מופיע קוד (`MQ-…`), רושמים אותו, מקישים "סיום" ומאפסים את הטאבלט.
6. האשף מסתיים, ו**הטאבלט נפתח ישר אל הקיוסק**.
7. **קובעים עכשיו קוד PIN של מנהל**, כמתואר בסעיף "Administrator PIN"
   למעלה, ומוודאים שהמסוף מבקש אותו.
8. רושמים מספר סידורי, גרסת Android, שעה ותוצאה. לעולם לא רושמים את קוד
   ה־PIN, את קוד השחזור או את סיסמת ה־Wi‑Fi.

### קוד ה־PIN של המנהל

קוד ה־PIN לעולם לא נמצא בקוד ה־QR. הוא נקבע בכניסת המנהל הראשונה. מרגע
שהקיוסק מופיע ועד שנקבע PIN, כל מי שמבצע את מחוות כניסת המנהל יכול לבחור
PIN. לכן קובעים אותו מיד ליד שולחן ההרשמה, שומרים את קוד השחזור במנהל
הסיסמאות של בית הספר, ומוסרים את הטאבלט לתלמיד רק אחרי שהמסוף מבקש את
ה־PIN.

### הערות ייחודיות ל־Samsung

- החשבון הנסתר של `com.samsung.android.mobileservice` והעקיפה
  `pm uninstall --user 0` שב־Runbook B **אינם רלוונטיים כאן**. אחרי איפוס
  להגדרות היצרן אין שום חשבון, ולכן הרשמה ב־QR לא צריכה ADB, ניפוי באגים
  ב־USB או הסרת חבילות. העקיפות האלה מיועדות רק להרשמה ב־ADB של טאבלט שכבר
  הוגדר.
- עדיין חובה להסיר את חשבון Samsung **לפני** האיפוס (שלב 1), בגלל נעילת
  ההפעלה מחדש והגנת האיפוס, ולא בגלל ה־Device Owner.
- משאירים את `PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED` על ברירת המחדל
  `true`. השבתת אפליקציות מערכת בזמן ההרשמה עלולה להסיר את מקלדת Samsung או
  את ספק ה־WebView שהקיוסק צריך.
- אם שש ההקשות לא עושות דבר, המכשיר כבר לא במסך הפתיחה הראשון או שההגדרה
  כבר התחילה. מאפסים שוב.

</div>

## Runbook A — QR enrolment on the setup wizard

1. **Factory reset.** Settings → System → Reset options → Erase all data, or
   the recovery-menu equivalent. Remove any Google account **before** wiping so
   factory reset protection does not lock the device afterwards.
2. **Stop at the welcome screen.** Do not add an account and do not complete the
   wizard. If the wizard was completed, reset again.
3. **Open the enrolment entry point.** Tap the welcome screen six times in the
   same spot. Wording, tap target and the number of taps vary by OEM; some
   builds ask to join Wi-Fi first and then offer the QR scanner.
4. **Connect to a network** if prompted, or rely on the Wi-Fi keys in the
   payload.
5. **Scan the printed QR code.**
6. **Let the wizard download and install the DPC** from the download location
   and verify the signing certificate against the checksum in the payload.
7. **Accept the management consent screen** the platform shows.
8. **Finish the wizard** and confirm the checks in "Prove Device Owner took
   effect".

Record for each device: model, Android build number, serial, payload SHA-256,
APK version code, the operator, and the outcome. Never record the Wi-Fi
passphrase, the administrator PIN or a recovery code.

> **Android 12 (API 31) and later.** Use an APK that includes both setup wizard
> handlers. Maakeh selects fully managed device mode and cancels setup
> if Android supplies an allowed-mode list that excludes it. After Android
> grants Device Owner, the compliance handler shows a progress screen and
> applies Maakeh's baseline policy through the same verified pass the
> console uses, recorded as `provisioning-compliance`. Protection is switched
> on by that pass. The wizard continues only when Android has read the whole
> policy back; an unverified or crashed pass cancels setup, and the failure is
> kept in the policy status and the audit log. A later compliance request
> returns immediately when a verified compliance pass was recorded or when
> setup is complete and the last policy pass was already verified. The
> recorded flag preserves an administrator's later decision to pause protection
> on devices that went through this compliance step. Both
> handlers require `BIND_DEVICE_ADMIN`. After setup, check ownership and policy
> read-back as described below. QR enrolment on physical devices is pending in
> [Group Q](hardware-validation.md#group-q--android-12-qr-enrolment).

## Light family filter (personal phone)

A profile for a personal phone, such as a Xiaomi POCO enrolled after a factory
reset. All apps keep working and the Play Store stays open. Web content is
filtered by **the Mac's DNS filter (ai-filter), reached over Tailscale**, so it
works away from home too. A public family resolver takes over while the Mac is
down.

### The LIGHT protection profile

`dg.profile=light` (QR) or `"profile":"light"` (PIN-proven policy document)
switches the device to LIGHT (`LightProfileStore`). A policy pass then works as
follows:

- **No app is hidden.** That includes the built-in browser, store and social
  catalogues and unselected apps. Links open in the default browser.
  - To hide specific apps anyway, select them in `BLOCK_SELECTED` mode, for
    example a browser with its own DoH.
  - An active kiosk keeps its containment.
- **Only controls an administrator chose explicitly** apply, plus the
  anti-bypass floor, which is always held:
  - VPN settings and Private DNS settings
  - factory reset and Safe Boot
  - unknown-source installs
  - adding users and profiles
  - date and time

  Accounts can be added, and the Play Store installs.
- **The owner settings still apply:** factory reset protection accounts, the OS
  update window, and the family filter below.

LIGHT relaxes Maakeh's core "hide by default" guarantee, so only the owner's QR
code, or a policy document applied with the administrator PIN, can turn it on.

- **The family filter is required.** LIGHT is refused while the family filter is
  off, and the family filter can't be turned off while LIGHT is on.
- **ADB stays as it was.** Developer options and ADB keep the profile default;
  LIGHT never opens them.

The simplest setup needs **no Mac and no Tailscale**: LIGHT plus the public
filter pinned as Private DNS. See [Without a Mac](#without-a-mac).

### DNS through the Mac over Tailscale

`ai-filter` already serves DNS on `0.0.0.0:53` and accepts tailnet clients
(`100.64.0.0/10`). Its blocked names answer `0.0.0.0`, and it answers the
Firefox DoH canary `use-application-dns.net` with NXDOMAIN.

**What Maakeh does on the phone** (the home filter's DNS-only mode, decided on
every policy pass):

- **Tailscale VPN:** pins Tailscale as the always-on VPN (signer pin optional).
  **Lockdown is on only while the Tailscale tunnel is up.**
  - Before sign-in, lockdown would block the sign-in browser and leave the phone
    with no network.
  - After a logout or an expired node key, it would do the same.
  - In both cases, Maakeh turns lockdown off and pins Private DNS to the public
    filter instead, so the phone stays on a filtered network.
  - In the Tailscale admin console, **disable key expiry** for this node.

  It configures Tailscale through managed config:
  - `ForceEnabled`;
  - the tailnet and login URL;
  - `UseTailscaleDNSSettings=always`;
  - no exit node, PAC proxy or CA.
- **Private DNS:** set to automatic, so Android uses the VPN's resolver (the
  Mac), only while the tunnel is up **and** the watchdog has confirmed the Mac
  filtering. Otherwise Private DNS is pinned to the public filter, and
  Tailscale's DNS is switched off (`UseTailscaleDNSSettings=never`). That way
  the public filter's hostname resolves through the underlying network, never
  through a Mac that isn't answering.
- **Chrome:** its own DoH is turned off (`DnsOverHttpsMode=off`).
- **Anti-bypass floor:** locked as listed above.

**Prerequisite, outside the phone: tailnet DNS.** Tailscale's Android app has
no per-device DNS-server setting. Its managed-config keys are listed in
`app_restrictions.xml`, and none sets a resolver. Android's Private DNS accepts
only DNS-over-TLS hostnames, not `100.x:53`. So the tailnet itself must point
DNS at the Mac:

- In the Tailscale admin console, open DNS → Global nameservers, add the Mac's
  Tailscale IP (`<mac-tailscale-ip>`, from `tailscale ip -4` on the Mac), and
  turn on "Override local DNS".
- This applies to **every** device on the tailnet that accepts Tailscale DNS,
  not just this phone. It's a household decision. Devices that should not be
  filtered (the Mac itself, admin laptops) can opt out with
  `tailscale set --accept-dns=false`.
- Don't add a public second nameserver there. Tailscale may race the two, and
  then the phone would sometimes bypass the Mac.

The phone checks the prerequisite and reports it. The console's **Family
filter** row (he/en) and the health export show:

- `family-filter.vpn-connected`: whether the tunnel is up;
- `family-filter.system-dns-filtered`: whether the canary looked up through the
  phone's own resolver path comes back filtered, which is the end-to-end check
  that the phone's DNS really reaches a filter;
- `family-filter.mac-dns`: the direct check of the Mac, one of:

- `UP`: the Mac answered the canary with NXDOMAIN, so it's filtering;
- `UNFILTERED`: something answered, but not as the filter would;
- `DOWN`: no answer.

### When the Mac is down

A watchdog job (`MacDnsWatch`) runs every 15 minutes, the JobScheduler minimum.
It asks the Mac's resolver directly (`<macDns>:53`, over Tailscale) for
`use-application-dns.net`, with two tries per run. The state changes only when
**two consecutive runs agree**, so one lost packet never flips the phone's DNS.
The behaviour is configurable with `onMacDown`:

- **`fallback` (default, recommended for this phone):** Private DNS uses the
  public filter in `host` until the Mac is confirmed filtering (`UP`). That
  covers the time after setup, when the Mac hasn't been checked yet, and the
  times it is `DOWN` or answering without filtering (`UNFILTERED`). The host
  defaults to `adult-filter-dns.cleanbrowsing.org` (DoT), which blocks adult
  content and enforces SafeSearch. Switching back to the Mac takes two
  agreeing runs, so up to about 30 minutes plus a policy pass.
- **`closed`:** with the tunnel up, nothing switches while the Mac is down, so
  DNS fails and there's no internet. With the tunnel down (before sign-in, or
  after a logout or key expiry), the public filter is still pinned, because a
  phone without the tunnel would otherwise be unfiltered.

**To verify on the device before relying on it** (not covered by unit tests):

- With the Mac switched off, confirm that the phone moves to the public filter.
- Confirm that Tailscale honours `UseTailscaleDNSSettings=never` and that
  `adult-filter-dns.cleanbrowsing.org` resolves.
- Confirm that pages still load.

### Without a Mac

Leave out `macDns` and the Tailscale route, and the phone uses the public filter
directly: Private DNS is pinned to `host` (CleanBrowsing adult, family, or any
DoT host). This needs no tailnet DNS change and no Tailscale at all. The rest is
the same: LIGHT, the floor and Chrome's DoH off.

```text
tools/provisioning_payload.py ... --profile light --family-dns adult
```

### Turn it on

**QR code**, so the phone comes up filtered straight from the setup wizard:

```text
tools/provisioning_payload.py ... --profile light --family-dns adult \
  --mac-dns <mac-tailscale-ip> --on-mac-down fallback \
  --tailnet T<id> --tailscale-login-url https://login.tailscale.com --tailscale-org "Family"
```

- These travel as the `dg.profile`, `dg.filter.familyDns`, `dg.filter.macDns`,
  `dg.filter.onMacDown`, `dg.filter.tailnet`, `dg.filter.loginUrl` and
  `dg.filter.org` admin extras.
- They're refused together with the remote options. A remote-managed device
  gets the family filter from its signed fleet policy instead (`filter`, the
  same shape as below). A fleet policy carries `profile: standard` only; the
  device refuses `light` (`remote-light-unsupported`).
- Install Tailscale from the Play Store and sign in. Until the tunnel is up, the
  phone is on the public filter with lockdown off. The next watchdog run after
  sign-in (within 15 minutes) turns lockdown on.

**ADB**, through the policy document (`apply-policy`, see
[Remote kiosk configuration over ADB](#remote-kiosk-configuration-over-adb)):

```json
{"schemaVersion":1,"profile":"light","filter":{"familyDns":{"enabled":true,
 "host":"adult-filter-dns.cleanbrowsing.org","macDns":"<mac-tailscale-ip>","onMacDown":"fallback",
 "tailscale":{"tailnet":"T<id>","loginUrl":"https://login.tailscale.com","organization":"Family"}}}}
```

What the QR code and the document cannot do:

- They only *create* the DNS-only Tailscale route, or re-assert the same one.
- A full (proxy) home filter, a different route, and turning the route off stay
  with the console's home filter screen. That screen keeps its teardown checks.

**Known bypass: browsers with built-in DoH.** Firefox honours the canary, and
the Mac answers it with NXDOMAIN, so Firefox turns its DoH off unless the user
forced it on. Other browsers may not honour it. Hide them with the policy
document's app section:

```json
"apps":{"mode":"BLOCK_SELECTED","allowed":["org.mozilla.firefox"]}
```

In `BLOCK_SELECTED`, the listed packages are the ones hidden.

**Xiaomi / HyperOS.** Enrol with the QR code from the welcome screen (tap it six
times). That route needs neither Xiaomi's "USB debugging (Security settings)"
toggle nor a Mi account, both of which the ADB route requires on MIUI and
HyperOS.

## Home filter

1. Use Android 10 (API 29) or later. Complete **Runbook A** to enroll
   Maakeh as Device Owner, set the administrator PIN, and verify the device has
   only the intended user and no work or private profile.
2. Install a current official Tailscale Android build (`com.tailscale.ipn`),
   sign in to the intended tailnet, and verify you can reach the home proxy
   through the intended exit node. Obtain the APK signing certificate's
   SHA-256 digest from a trusted source. Enter it under **Management identity**
   for the default package, or directly in **Home filter network** for the
   selected package. An absent or mismatched pin leaves the VPN untrusted.
   An alternate package must be a trusted Tailscale build that implements the
   same Android managed configuration schema.
3. In **Home filter network**, enter the tailnet ID, the HTTPS coordination
   server URL (prefilled for Tailscale), one stable exit node ID from the
   admin console, and the organization name. Enter the PAC URL for the family
   mitmproxy service. Prefer HTTPS with an already-trusted certificate. If the
   filter needs a user CA, select its single **public** PEM or DER certificate.
   Keep the proxy private key on the server. Select **Enable home filter**.
4. Optionally enter an HTTPS check URL and its expected response. Use an
   endpoint that returns HTTP 200 with the exact configured UTF-8 text only
   when reached through the home filter. Use a TLS certificate Maakeh
   already trusts, and keep the response at or below 1 KiB without redirects.
   The app checks it in the background, with a four-second deadline, and
   does not log the response body.
5. Reboot the device and verify the settings again. Inspect the installed
   Tailscale client and verify it uses the configured exit node. Test the
   canary from mobile data and another Wi-Fi network. Confirm ordinary apps
   lose access when the tunnel goes down. Test direct connections from apps
   that ignore the PAC and verify the home gateway denies unauthorized egress,
   including alternate DNS and IPv6 routes.

Maakeh reads back the VPN signer, per-app uninstall block, always-on VPN
with lockdown and no exemptions, managed configuration, opportunistic
(automatic) Private DNS, recommended PAC URL, selected CA when configured, and
device restrictions. The [Tailscale Android managed configuration schema] and
[Tailscale system policies] specify `ForceEnabled=true`, `Tailnet=required:<ID>`,
`LoginURL`, `ExitNodeID`, `ExitNodesPicker=hide`, `ExitNodeAllowLANAccess=never`, and
`ManagedByOrganizationName`. Android confirms it stored these values. Verify
that the installed client applies them. The Android schema currently has no
published sign-out or account-switching restriction. Check these paths with the
deployed client and keep the administrator PIN available for local recovery.
An older Maakeh profile without routing settings must be disabled and
configured again. A corrupt configuration records an apply failure and leaves
the existing device policy in place pending administrator recovery.

The console displays **Android settings confirmed** after Android read-back.
**Home filter active** also requires a passing configured HTTPS check. A failing
check leaves the filter status inactive and the Android policy in force. The
check measures reachability at the time it runs. It cannot certify enforcement
for every app or network path.

The app allowlist keeps the configured VPN package visible while the home
filter is enabled. Pausing app protection keeps the home-filter restrictions,
including install and uninstall controls, app settings, date and time, work
profile creation and, on Android 15 (API 35) or later, Private Space creation.
Maintenance cannot relax these controls. While all app installation is
restricted, plan Maakeh and Tailscale updates with the administrator.
**Remove certificate** removes the selected CA. **Turn off home filter** clears
the profile's VPN, managed settings, proxy and selected CA, and releases its
restrictions. Other Maakeh policies continue to govern their own
restrictions. The Private DNS mode remains automatic after disable.

Android exposes the effective PAC URL through `ConnectivityManager`. This
read-back cannot distinguish a matching Wi-Fi PAC from the global PAC, so
Maakeh also requires evidence that the global setter ran successfully.
A matching Wi-Fi PAC can also leave removal unconfirmed. Some apps ignore
Android's recommended proxy, and Android may exempt system traffic from VPN
lockdown. Restrict device egress at the family gateway, use a full tunnel,
and verify that split tunneling and direct LAN access cannot provide an
unfiltered path. Omit `DIRECT` from the PAC.

Apps that pin certificates or ignore user CAs cannot have their encrypted
traffic inspected. Apps targeting Android 7 or later ignore user-added CAs by
default unless they opt in. For those apps, the family filter can only allow
or deny their domains when traffic passes through the family gateway and the
domain is identifiable.

See [Android VPN management](https://developer.android.com/work/dpc/network-telephony.html),
[Android CA trust defaults](https://developer.android.com/privacy-and-security/security-config),
and [Tailscale exit nodes](https://tailscale.com/docs/features/exit-nodes).

[Tailscale Android managed configuration schema]: https://github.com/tailscale/tailscale-android/blob/main/android/src/main/res/xml/app_restrictions.xml
[Tailscale system policies]: https://tailscale.com/kb/1315/mdm-keys

### Chrome and approved apps through the home filter

With protection on, every browser, application store and well-known social or
messaging app is hidden. **System policy → Exemptions from the built-in block**
offers two narrow, default-off exceptions. Adding either needs the
administrator PIN session, as does clearing all approvals. An ordinary removal
can start without a session. If a session ends while a change is in progress,
the change is refused before saving. Edits require protection to be on
("Resume protection to change approvals" otherwise). Each save is written to
the audit log (before → after) and followed by a protected pass. If a save
fails, the console reports the failure and the running process ignores all
exemptions on subsequent passes until a save succeeds. The next edit still
starts from the last saved decision. Any save while the failure is unresolved,
including a removal, requires an administrator session. The audit log records
when a removal was saved without a session.

**Chrome.** Only `com.android.chrome`, only on Android 10 or later, and only
while Chrome is not the system WebView provider; otherwise the exemption is
inert (shown as not available) and Chrome is handled exactly as without it. Its
single current signer must be Google's release certificate. Each protected pass
shows Chrome only when:

- an administrator exempted Chrome;
- the home filter is enabled and protection is active (not paused);
- Chrome's managed configuration was written with
  `setApplicationRestrictions` and read back before Chrome is unhidden.

The configuration makes Chrome fail closed on its own:

- `ProxySettings` (a JSON string, the form Chrome's Android schema uses for
  dictionary policies) set to
  `{"ProxyMode":"pac_script","ProxyPacUrl":"<filter PAC>","ProxyPacMandatory":true}`.
  `ProxyPacMandatory` exists only inside `ProxySettings`
  ([`ProxySettings.yaml`](https://source.chromium.org/chromium/chromium/src/+/main:components/policy/resources/templates/policy_definitions/Miscellaneous/ProxySettings.yaml),
  supported on Android from Chrome 30), so the separate, deprecated
  `ProxyMode`, `ProxyPacUrl`, `ProxyServer`, `ProxyServerMode` and
  `ProxyBypassList` keys are removed rather than written.
- `IncognitoModeAvailability=1`, `DnsOverHttpsMode=off`,
  `DeveloperToolsAvailability=2` (honoured only by Chrome versions that
  support it on Android; older ones ignore it),
  `BrowserSignin=0`.

A pass that does not continue the last verified one — resuming from pause,
the first pass after boot, a pass after a failed or interrupted one, or any
change to the home filter settings since — hides Chrome in its opening step
before protection is marked active, whatever stored state says, and shows it
again only at the end of that same pass once the filter's own reconciliation
confirms the VPN, PAC and CA. Every protected pass starts with one containment step, before any early return
(unreadable home filter settings included): each installed catalogue social app
without a verified exemption is hidden, a browser-backed WebView provider is
suspended by the existing routine, and Chrome, unless it is already allowed, is
hidden; each is read back, and a pass that stops on unreadable settings records
what Android reports before it returns. Chrome's configuration is written only
after Android confirmed that hide. Chrome is shown again only after the home
filter's own reconciliation in the same pass reported no error (so enabling the
filter with a missing VPN app keeps it hidden); a show Android does not confirm
is undone, and links follow that final result. The home filter can be turned off, or its CA
removed, only when no Chrome approval is saved (an unreadable approval record
counts as saved) and, while protection is on, Android reports Chrome hidden,
suspended or not installed right now. `HomeFilterController` checks this live,
before any change; the home filter screen explains a refusal. A teardown that
was requested earlier and is still pending is held the same way on every pass,
including boot: each pass settles once, after containment, which filter
settings it enforces, and a held teardown is "on" to every step — system
policy (its required restrictions stay), packages and the filter's own
reconciliation — while the pass reports why. Maintenance windows (open and
restore) and pausing protection use the same settled state, from one helper
(`HomeFilterController.settledFilter`), so no policy writer treats a held
turn-off as off.
Chrome can be approved only while the filter is on, nothing is pending, and its
CA (if the profile has one) is installed. `DISALLOW_CONFIG_CREDENTIALS`
restricts CA removal in Android Settings during the approval, subject to the
confirmation limit below. Maakeh sets and reads it back before saving a
Chrome approval. Each pass confirms the restriction before checking the CA
for Chrome's release. The teardown guard must allow teardown before
Maakeh lifts the restriction, so a refused hide keeps it in force. Every save
writes a format marker, and one parser reads the record for every use
(enforcement, kiosk eligibility, the teardown guard, the console and edits): a
file that exists without the marker — zero bytes, damaged, or an older format —
is unreadable, enforces no approval and refuses filter teardown. Pausing first
removes the evidence a later pass would use to continue a verified one, and is
refused if Android does not persist that. If the
stored exemption record cannot be read, no exemption applies, ordinary edits
are refused, and only an explicit "Clear all approvals" replaces it. A failed
save restores the exact stored record. A Chrome that is
disabled in Android is never shown. A home filter save that
fails to persist restores the previous settings in memory and still runs a
pass. Every Android state the console shows is read live when the screen opens
or returns, never from a stored result: a disabled app reads as disabled, an
uninstalled one as not installed, and every saved social approval is listed
(installed or not) so it can still be removed. A refused hide is an error, so the pass is
reported unverified. The console shows, per app, only what Android last
reported for the current decision. While Chrome is shown, `http`/`https`
links route to it; Custom Tabs and Trusted Web Activities that
open in Chrome run inside the Chrome package and follow its managed
configuration. Network enforcement for every app stays the home filter's
always-on VPN in lockdown; Chrome does not re-prove it.

**Approved social and messaging apps.** Only packages in a fixed, reviewed
list (`BuiltInBlockExemptions.EXEMPTABLE_SOCIAL`). Each approval pins the
app's single current signer digest. Every pass (package changes trigger one)
re-reads it with the hidden-package query and shows the app only on an exact
match. A different or unreadable signer requires containment. Such an app can
be a single-app kiosk target only while its exemption verifies. Application stores
and browsers can never be approved this way, and a built-in blocked package
cannot be configured as the home filter's VPN.

**Known limits.**

- After a reboot, a Chrome that was shown before it may stay visible until
  the first protected pass runs (Maakeh does no direct-boot work). Its
  managed configuration — the mandatory filter proxy — and the always-on VPN
  lockdown still apply in that window, and the first pass hides it unless it
  continues the last verified pass.
- A CA-removal confirmation already open in Android Settings when a Chrome
  approval is saved can still complete because the confirmation handler does
  not recheck `DISALLOW_CONFIG_CREDENTIALS`. The next protection pass detects
  the missing CA and tries to reinstall it. If the pass cannot verify the CA,
  it hides Chrome. Chrome may stay visible if reinstallation succeeds and
  the pass verifies the filter. Chrome's managed PAC and the always-on VPN
  lockdown stay in force.
  [AOSP confirmation handler](https://android.googlesource.com/platform/packages/apps/Settings/+/refs/heads/main/src/com/android/settings/TrustedCredentialsDialogBuilder.java#163)
- A failed link-routing step does not hide Chrome or fail the pass: links
  fall back to the blocked page and the failure is logged on every pass and
  audited once, when it starts and again when it recovers.
- Android refuses to hide an active device administrator. Such an app cannot
  be approved, and an approved app that becomes one loses its approval on the
  next pass. A catalogue app whose hide is refused is suspended instead; if
  Android refuses that too, the app stays launchable and every pass reports
  `CONTAINMENT_REFUSED` for it (audited when the set of such apps changes).
  Remove the app's administrator access in Android Settings.
- Removing an approval, or clearing all approvals, first hides (or suspends)
  the affected apps, including Chrome when its exemption is in scope, and
  only then saves the removal. For an unreadable record, this includes every
  installed social app in the approval catalogue. If Android refuses, the
  removal is still saved, the console reports it, and every pass keeps trying.
  After a failed save, the running process keeps enforcing containment on
  later protection passes until a save succeeds. Pausing protection lifts a
  containment suspension too.

- Web content that another app renders itself (its own WebView or in-app
  browser) does not follow Chrome's policies; it is filtered only at the
  network boundary. Constrain it at the gateway, as above.
- Pausing protection is an administrator action that lifts it: every hidden
  app, Chrome included, becomes visible until protection is resumed.

## Runbook B — ADB fallback

Use when there is no camera path, when the OEM wizard has no QR entry point, or
during a rehearsal at a bench.

1. Factory reset and stop at the welcome screen, as above.
2. Complete the minimum wizard steps needed to reach developer options without
   adding an account, then enable USB debugging.
3. Install the exact release APK:

   ```bash
   adb install /secure/releases/device-guard-pilot-v0.6.0.apk
   ```

4. Set the device owner (pilot and production builds alike):

   ```bash
   adb shell dpm set-device-owner \
     il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver
   ```

5. Verify as below, then finish the wizard.

`dpm set-device-owner` fails once an account exists on the device — the usual
cause of "Not allowed to set the device owner because there are already several
users on the device". The remedy is another factory reset, not a flag.

**Samsung: a hidden account after removing the Samsung account.** On Samsung
tablets (seen on a Galaxy Tab A11, Android 16), `com.samsung.android.mobileservice`
can keep a hidden account even after the Samsung account was removed in
Settings, so `dpm set-device-owner` still reports existing accounts
(`adb shell dumpsys account` shows it). Remove the package for user 0 only,
set the device owner, then restore it:

```bash
adb shell pm uninstall -k --user 0 com.samsung.android.mobileservice
```

```bash
adb shell dpm set-device-owner \
  il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver
```

```bash
adb shell cmd package install-existing --user 0 com.samsung.android.mobileservice
```

`pm uninstall -k --user 0` keeps the system package on the device and only
removes it for the user, so `install-existing` brings it back unchanged.

ADB remains the pilot's break-glass recovery path and is deliberately still
enabled by the pilot profile. It cannot be withdrawn until the signed
self-update drill in the production roadmap has passed on real hardware.

## Setting the admin PIN from a computer

Whenever USB debugging is allowed, anyone with an authorized ADB connection (or
a tool running as the shell UID) can set, verify, or replace the local
administrator PIN over ADB through Maakeh's shell-only provider
(`<applicationId>.shellpin`, i.e. `il.co.shalommaman.deviceguard.shellpin`;
`com.example.lockdowndpc.shellpin` only on devices still on the retired ID).

```bash
# Set the initial administrator PIN (6 to 12 digits; refuses if a PIN already exists)
adb shell content call --uri content://<authority> --method set-initial --extra pin:s:<PIN>

# Verify the administrator PIN (goes through the normal progressive lockout policy)
adb shell content call --uri content://<authority> --method verify --extra pin:s:<PIN>

# Replace the administrator PIN (requires the current PIN and rotates the recovery code)
adb shell content call --uri content://<authority> --method replace \
  --extra current:s:<CURRENT_PIN> --extra pin:s:<NEW_PIN>
```

The provider accepts only the ADB shell caller (UID `2000`) and refuses every
other UID, including `root` (UID `0`). `DISALLOW_DEBUGGING_FEATURES` is enabled
by default only on production builds: pilot builds keep ADB enabled as the
break-glass path, and a production maintenance window can clear it temporarily,
so treat the provider as reachable whenever USB debugging is allowed on the
device. Within that boundary, `set-initial` only works when no PIN is
configured, and `verify` and `replace` enforce the same progressive lockout
policy as the on-screen PIN prompt (and do not accept a recovery code). On
success, `set-initial` and `replace` return `status=ok` together with the
generated `recovery` code — store that recovery code safely off the device. If
the PIN was saved but rotating the recovery code failed, the call returns
`status=pin-saved-recovery-failed` with an error `code` so the caller knows the
new PIN took effect and must generate a recovery code separately. A successful
`replace` also locks an administrator session that is open on the device; an
open maintenance window is not affected.

The PIN is saved before the recovery code is rotated. If the call ends without
a result in between (for example, the app process is killed), the new PIN is
already active but the previous recovery code stays valid, or no recovery code
exists after `set-initial`. Check which PIN is active with `verify`, then run
`replace` with that PIN as both `current` and `pin`: it keeps the PIN, rotates
the recovery code and returns the new one. The same command recovers from
`pin-saved-recovery-failed`, with two exceptions:

- `recovery-pin-reset-pending`: a recovery code was just used on the device.
  `verify` and `replace` fail until that reset ends (up to 3 minutes). If it
  set a new PIN, the recovery code it showed on the device is the valid one.
- `recovery-code-mode-refused`: the device is no longer managed by a local
  PIN, so the provider cannot issue a recovery code.

> **Security note.** The PIN passed via `--extra` appears briefly in the
> device's shell process list (and in the computer's shell history if typed
> interactively). Run these commands only over USB on a trusted computer, and
> never log or commit the PIN or the returned recovery code.

## Remote kiosk configuration over ADB

From 0.6.1 a second shell-only provider, `<applicationId>.shellkiosk` (e.g.
`com.example.lockdowndpc.shellkiosk` on pilot builds), reads the kiosk status,
stores a multi-site kiosk and locks or unlocks the device without touching the
on-device console. It exists because `adb shell input text` cannot type Hebrew
tile labels, and because driving the console over ADB is fragile.

| Method | Extras | Does |
| --- | --- | --- |
| `status` | none | Mode, state, `locked`, tiles (`siteN-label`, `siteN-label-b64`, `siteN-url`), `extra-origins`, `protection`, and `readback` (`ok` or the mismatches between the device and the stored profile). Never a PIN. |
| `get-policy` | none | The whole local policy as one JSON document (`policy`, and `policy-b64`). See [the local policy document](#the-local-policy-document). |
| `validate-policy` | `policy` or `policy-b64` | Dry run: the schema and the console's rules, nothing is written, no PIN. |
| `apply-policy` | `pin`, `policy` or `policy-b64` | Validates the whole document first, then applies it section by section through the console's own writers and audit log. |
| `set-multi-site` | `pin`, `site1-label`/`site1-url` … `site4-label`/`site4-url`, optional `app1-package` … `app4-package` with optional `appN-label`, optional `extra-origins`, optional `lock:b:true` or `lock:b:false` | Shortcut for a kiosk-only `apply-policy`. Validates exactly like the console (`KioskConfigValidator`/`KioskSites`) and stores the profile through `KioskController`. Saving re-arms a locked kiosk, as in the console; without a `lock` extra the previous lock state is restored in the same call. |
| `lock` | `pin` | Same as the console's "lock the device now": enters kiosk and brings the kiosk host forward. |
| `unlock` | `pin` | Same as the console's exit. |
| `frp-status`, `frp-set`, `frp-confirm` | see [FRP](#factory-reset-protection-accounts) | The owner's factory reset protection accounts. |
| `reapply` | `pin` | The console's "apply protection": a full verified policy pass (`code=applied`). |
| `lock-screen` | `pin` | Locks the screen now (`DevicePolicyManager.lockNow`). |
| `health` | `pin` | The health report the console exports (`health`, `health-b64`). |
| `audit` | `pin` | The audit log as the console shows it (`audit`, `audit-b64`). |
| `update-check` | `pin` | Checks the signed update channel now (`update-up_to_date`, `update-installing`, `update-busy`, `update-failed`, `update-disabled`). |
| `maintenance` | `pin`, `open` (capabilities, e.g. `wifi_settings,app_store_access`) and `minutes` (1 to 240), or `cancel:b:true` | Opens a bounded maintenance window, or ends the open one, through the console's maintenance guard (same bounds, restore and audit). |
| `session-clear` | `pin` | The console's "End the lesson now": clears the kiosk sites' sign-ins, cookies, storage and cache. Returns `session-cleared` on success, `session-clear-failed` when clearing fails, or `session-clear-timeout` if the shell stops waiting. |

Rules:

- Only the ADB shell (UID `2000`) is served, like `shellpin`.
- Every change needs the administrator `pin`. It goes through the same
  progressive lockout as the on-screen prompt and is charged to the **same**
  small shell-only attempt budget as `shellpin` (3 attempts in all, below the
  first on-device penalty; an on-device unlock restores it). A recovery code is
  not accepted. A correct PIN opens no console session; it authorizes that one
  kiosk change only.
- Any extra may be given in base64 (UTF-8) instead by adding `-b64` to its name,
  e.g. `site1-label-b64`, `site2-url-b64`, `extra-origins-b64`. Use this from
  PowerShell or any shell that may re-encode Hebrew. Giving both forms of one
  extra is refused.
- `extra-origins` takes bare HTTPS origins separated by commas, spaces or
  newlines.
- An unknown extra (a typo such as `site1-lable`) is refused before the PIN is
  compared, so it never costs an attempt.
- Results are `status=ok|error` plus a `code`: for example `configured`,
  `configured-and-locked`, `locked`, `unlocked`, `already-unlocked`,
  `pin-required`, `pin-mismatch`, `pin-locked` (with `remainingMillis`),
  `shell-locked`, `invalid-configuration` (with the validator `errors`),
  `not-configured`, `unverified` or `policy-pass-timeout` (the change was stored
  but the device did not confirm it within 30 s; check `status`).
- `shellpin disable` turns this provider off too (`code=disabled`).

### The local policy document

`get-policy` returns, and `apply-policy` takes, the `localPolicy` shape of the
bundled v1 contract (`app/src/main/assets/v1.schema.json`). It carries every
console setting except the PIN and the recovery code, which stay on the device by
design. Its `kiosk`, `apps`, `homeFilter`, `systemControls`, `managementPins`,
`filter` and `profile` sections are exactly the shapes a fleet policy carries
(a fleet policy refuses `profile: light`), so a server path pushes
the same document through the same pipeline (`LocalPolicyApplier`).
`ConsoleParityTest` fails the build when a console action has neither a document
field nor a shell method.
The `classroom` section is local only: v1 fleet policies do not carry it. It is
applied first; every field in it is optional, and a field that is absent keeps
its stored value.

```json
{
  "schemaVersion": 1,
  "kiosk": {
    "mode": "MULTI_SITE",
    "sites": [
      {"label": "מעקב למידה", "url": "https://maakav-lemida.com", "icon": "📚"},
      {"label": "קידום קריאה", "url": "https://kidumlemida.com", "color": "#0B6E4F"}
    ],
    "allowedOrigins": ["https://kvofzfquirmrvuvmyceu.supabase.co"],
    "title": "בית הספר",
    "statusBar": true,
    "powerMenu": true,
    "siteHeader": "autoHide",
    "homeButtonCorner": "bottomEnd",
    "rememberLastSite": true,
    "locked": true
  },
  "apps": {"mode": "BLOCK_SELECTED", "allowed": [], "playCompatibility": false}
}
```

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `kiosk.mode` | `OFF`, `SINGLE_APP`, `SINGLE_SITE`, `MULTI_SITE` | — | As in the console. `OFF` clears the kiosk. |
| `kiosk.targetPackage` / `kiosk.siteUrl` | package / HTTPS URL | — | Single-app / single-site target. |
| `kiosk.sites[]` | `label` (≤ 40, or a translation map such as `{"he": "מעקב למידה", "en": "Learning Tracker"}`), `url` (HTTPS), optional `icon`, optional `color` | — | One to four tiles. A map stores its Hebrew label (else English) as the site label and shows the translation for the kiosk language. |
| `kiosk.locale` | `he`, `en` | the device / console language | Language and direction of the kiosk screens (Hebrew right-to-left, English left-to-right), including the clock and date format. |
| `kiosk.sites[].icon` | an HTTPS URL on an allowed origin, or a short glyph (an emoji) | the icons the site's start page declares (`<link rel="apple-touch-icon">`, `<link rel="icon">`), then `/apple-touch-icon.png` and `/favicon.ico`, on an allowed origin only, fetched once and cached, else a letter | Tile icon. |
| `kiosk.sites[].color` | `#RRGGBB` | a built-in palette | Tile colour. |
| `kiosk.allowedOrigins` | bare HTTPS origins, ≤ 8 | none | Extra navigable origins (sign-in). |
| `kiosk.navigation` | `sites`, `open` | `sites` | `SINGLE_SITE` and `MULTI_SITE` only. `sites`: the WebView navigates only to the tiles' origins and `allowedOrigins`. `open`: to any `https://` address; every other scheme is still refused, and lock task still holds the device. See [kiosk-mode.md — Open navigation](kiosk-mode.md#open-navigation-kiosknavigation-open). Also in a fleet policy. |
| `kiosk.apps[]` | `package` (an installed app), optional `label` (≤ 40) | none | `MULTI_SITE` only. One to four installed-app tiles after the site tiles, six tiles at most. Each app must pass the single-app rule on the device (no browser, store, Settings or social app; installed, enabled, launchable). While the kiosk is locked lock task permits exactly these apps, and Home returns to the tiles. See [kiosk-mode.md — App tiles](kiosk-mode.md#app-tiles). |
| `kiosk.title` | text, ≤ 40 | "בחרו אתר" / "Choose a website" | Launcher title. |
| `kiosk.statusBar` | boolean | `true` for site kiosks, `false` for single-app | Read-only status bar (clock, battery, Wi-Fi): `LOCK_TASK_FEATURE_SYSTEM_INFO`. |
| `kiosk.powerMenu` | boolean | `true` for site kiosks, `false` for single-app | Power long-press menu (power off, restart): `LOCK_TASK_FEATURE_GLOBAL_ACTIONS`. |
| `kiosk.siteHeader` | `compact`, `autoHide`, `hidden` | `autoHide` | The "all websites" header on an open site. `compact`: a 40 dp bar with an icon-only button. `autoHide`: slides away after 3 s and comes back with a swipe down from the top edge or a tap on the small pill. `hidden`: only a floating round button. With a single site there is no header at all. |
| `kiosk.homeButtonCorner` | `topEnd`, `bottomStart`, `bottomEnd` | `bottomEnd` | Corner of the floating button in `hidden` mode. `topStart` is refused: it is the administrator corner. |
| `kiosk.rememberLastSite` | boolean | `false` | Reopen the last open tile after a reboot or restart. |
| `kiosk.adminControls` | boolean | `true` | The small settings icon next to the kiosk clock (and on the offline, error and app-home screens). It asks for the administrator PIN, then opens a sheet with a Wi-Fi network picker, screen brightness and media volume, without leaving the kiosk. Shown only under a local PIN (a remotely managed device has none). |
| `kiosk.brightness` | `0`–`255` or `"auto"` | absent: the device's own level | Screen brightness, set by the Device Owner (`setSystemSetting`, API 28+); `"auto"` turns on adaptive brightness. The sheet writes the same field. API 26–27 dim only the kiosk window. |
| `kiosk.volume` | `0`–`100` | absent: the device's own level | Media volume in percent. Applied when it changes and when the kiosk is entered; the volume keys keep working in between. The sheet writes the same field. |
| `kiosk.wifiAccess` | `approved`, `open` | `approved` | Who may change Wi-Fi from inside the kiosk. `approved`: only the PIN sheet adds networks; a remote kiosk with no network may re-enable approved profiles. `open`: anyone at the tablet may join any network (visible, or added by name with open / WPA2 / WPA3 personal and a password typed on the device), with no PIN, online or offline, under a local PIN or remote management. It saves through the Device Owner, stays in lock task, keeps `DISALLOW_CONFIG_WIFI` and never opens Settings; see [kiosk-mode.md](kiosk-mode.md#open-wi-fi-access-kioskwifiaccess-open). A signed fleet policy may carry it, unlike `adminControls`, `brightness` and `volume`. |
| `kiosk.locked` | boolean | keep the current state | Lock (enter kiosk) or unlock. |
| `apps.mode` | `ALLOW_SELECTED`, `BLOCK_SELECTED` | — | App filtering mode. |
| `apps.allowed` | package names | — | The selection for that mode. |
| `apps.playCompatibility` | boolean | keep | Play Store compatibility. |
| `apps.systemSelection[]` | `package`, `signerSha256`, `versionCode` | keep | System or OEM packages to manage. Each must be admin-selectable and installed with exactly that signer and version code; the risk acceptance is recorded as the console's review screen records it. `get-policy` exports the *accepted* identity, so after an OEM update in place re-applying it fails with `identity-mismatch` until someone reviews the new version. |
| `protection` | `on`, `paused` | keep | Managed filtering. `paused` is applied first; `on` last, as a full verified pass. `on` needs an app selection (`apps`), except under the LIGHT profile, which hides nothing by default. |
| `profile` | `standard`, `light` | keep | The LIGHT protection profile; see [Light family filter](#light-family-filter-personal-phone). |
| `filter.familyDns` | see [Turn it on](#turn-it-on) | keep | The light family DNS filter and its Tailscale route. |
| `homeFilter` | the fleet policy's `homeFilter` shape (`enabled`, `vpnPackage`, `pacUrl`, `routing`, optional `vpnSignerSha256`, `caCertificate`, `canary`) | keep | The home filter (proxy over Tailscale). A different filter is changed in two steps: `{"enabled": false}` (read back), then the new one. |
| `systemControls` | `{"<control>": true\|false}`, the 16 keys of the fleet policy | keep | System restrictions. `wifi_configuration: true` is the Wi-Fi lock. The kiosk, filter and profile floors still apply on top. |
| `managementPins` | `{"com.tailscale.ipn": ["<sha256>", …]}` | keep | Signing-certificate pins of management apps. |
| `systemUpdateWindow` | `HH:MM-HH:MM` | `02:00-04:00` | Daily OS update install window. |
| `frp.accounts`, `frp.confirmed` | numeric Google account IDs, ≤ 10; boolean | keep | The owner's FRP accounts. A new list is stored confirmed (the document is the reviewed list); `[]` clears them. Accounts waiting for confirmation (from a QR code) are confirmed only by `"confirmed": true`; `get-policy` exports `false` for them, so re-applying an export never confirms them. |
| `schedule.enabled` | boolean | keep | Night and work hours, both on or both off (the console's switch). |
| `builtInExemptions` | `chrome` (boolean), optional `social[]` (`package`, `signerSha256`) | keep | Built-in block exemptions, with the console's rules (Chrome only through a ready home filter; social apps signer-pinned). Only while protection is on, in a document that does not also change `protection`. |
| `locale` | `system`, `he`, `en` | keep | The console language. |
| `setup.deferHides` | boolean | `true` | While Android reports setup incomplete (`user_setup_complete`), a policy pass hides nothing: not the setup wizard, the Play Store, the Google app, the kiosk escape surfaces, the LIGHT selection, social apps or link handlers. Everything is hidden in the first pass after setup completes (a content-triggered job), or once 30 minutes of deferral have been counted from the first deferring pass (normally the provisioning pass) if setup has not completed by then. Every check (each pass, and a checkpoint job requested every minute) decides from saved values only: it adds the device's monotonic time since the last saved check to a saved count that never goes down. Android may run a checkpoint later than requested (for example on an idle device in Doze); that never shortens what is counted. A second, independent trigger is an alarm set for the moment the cap falls due on the monotonic clock (exact and allowed while idle when exact alarms are permitted, otherwise allowed while idle, which Android may still delay by some minutes); it counts the deferral the same way and runs a pass once it has ended. The alarm is cancelled when the deferral ends. Anything the count cannot see ends the deferral at once (fails closed): a reboot during the deferral (the gap before the shutdown is unknown, so it counts as reaching the cap), a boot count that cannot be read, a wall clock set earlier than the start, a count or end marker that cannot be saved or read (an end marker that cannot be saved still holds in the running app), or neither the checkpoint job nor the alarm can be scheduled; an end other than the cap is logged and written to the audit log (`setup-deferral-ended:<reason>`). Once ended, the deferral never resumes on that enrolment, and every pass hides as if setup were complete, except the setup wizard. A `user_setup_complete` that cannot be read or is not a number counts as complete for this deferral (an absent value still means setup is running). A pass that deferred is stored as not verified: health reports `REQUESTED_NOT_VERIFIED` (never `VERIFIED`), with `hides-deferred:setup` in the pass errors (`passErrors` in the remote report) and the finding `policy.hides-deferred-setup` (unverified), until a pass applies the hides. Its reconciliation record is `DEFERRED` (finding `reconciliation.deferred-setup`, unverified), never `VERIFIED`, and callers waiting for that pass (a kiosk change, a policy document) are told it is not verified; both answers come from the pass result itself. The provisioning pass itself still succeeds. `false` hides during setup as before, except the setup wizard, which is always left alone until setup completes. The same switch is a row on the console's system policy screen, and in a QR code it rides in `dg.policy` (`--policy`). Local only. |
| `wifi.networks` | up to 3 of `ssid`, `security` (`NONE`, `WPA`, `SAE`), optional `hidden`, write-only `password` | keep | The Device Owner's Wi-Fi networks, the whole set; see [Pre-configured Wi-Fi networks](#pre-configured-wi-fi-networks). Local only: a fleet policy never carries it. |

| `classroom.deviceName` | text, ≤ 40, `""` clears it | none | The tablet's name. See [Classroom switches](#classroom-switches). |
| `classroom.sessionReset` | `off`, `button`, `nightly`, `both` | `both` for new provisioning, `off` on unconfigured upgrades | When the kiosk clears site sign-ins and data between students. |
| `classroom.sessionResetTime` | `HH:MM` | `02:30` | Local time of the nightly clear. |
| `classroom.updateRing` | `pilot`, `general` | `general` | Staged-update ring. |
| `classroom.updateDelayHours` | integer, 0–336 | `24` | Wait of a `general` tablet after publication. |
| `classroom.schoolHours` | `enabled` (boolean), `days` (`sun` … `sat`), `start`, `end` (`HH:MM`), `timeZone` (IANA) | off, `sun`–`fri`, `07:30`–`16:00`, `Asia/Jerusalem` | When a site kiosk is open. Absent fields keep their stored values; the result must close after it opens. |

#### Pre-configured Wi-Fi networks

`wifi.networks` lists up to three networks the Device Owner saves as its own, so
the tablet joins whichever is in range and roams between them. Each is
`{"ssid": "...", "security": "NONE|WPA|SAE", "hidden": false, "password": "..."}`
(`WPA` is WPA/WPA2 personal and also joins a WPA3 transition network; `SAE` is
WPA3 only). WEP and enterprise EAP are refused.

**The list is the whole set.** It names every network the documents keep: a
network an earlier document saved and this list leaves out is removed, and
`"networks": []` removes them all. A document without `wifi` changes nothing. The
QR code's own provisioning network (`--wifi-ssid`) stays outside the set: a
document never removes the network the tablet enrolled on, and `get-policy` does
not list it. Listing its SSID with a password replaces it and moves it into the
set. Saves run before removals, and when a network fails to save nothing is
removed, so the tablet never loses the networks it can reach.

Every removal reads the platform's network list once and acts only on what that
one read shows for the stored network id, SSID and security type. It deletes the
network when the list shows exactly that network once, under its stored id with
one security type. When the list shows the SSID with several or unrecognised
security types, or has the SSID under a different id, the DPC removes nothing.
The DPC counts a network as already gone only when the read is the Android 12+
list of the DPC's own networks, which is complete, and that list is not empty and
lacks the network. The Android 8 to 11 list covers every app's networks, filtered
by permissions, and is never treated as complete.

One case removes by the stored id alone. On Android 8 to 11, when the list cannot
be read at all or comes back empty (Android 10 and 11 list nothing without
location access, which the DPC does not hold), and the stored id was recorded in
the current boot, the DPC removes the network by that id. Android does not hand a
network id out again within a boot, so that id still names the network the DPC
saved. The removal counts only when the platform confirms it; otherwise the record
stays pending. This never applies to a list that is readable but ambiguous or
conflicting, to Android 12 and later, or to an id from an earlier boot. An id is
recorded with the boot Android issued it in only when the platform's save returns
it. Records written by older builds carry no such boot (a pending removal from an
older build records only when the removal was queued, which says nothing about
the id), so they never qualify: they stay pending and reported until the
Android 12+ list confirms them.

A removal that is not done stays recorded as a pending removal and is reported
(`wifi:remove-failed` from the document apply that tried it, `wifi:remove-pending`
from the Wi-Fi read-back of every later policy pass); every later pass, including
the recurring policy pass, tries it again. This
holds both for a network a document leaves out and for the old configuration of
a network that changed security type, and a pending removal never holds up the
document's other removals. Android may hand out network ids again when it reloads
its saved networks after a reboot. Outside the boot that recorded its id (or when
that boot is unknown), a pending removal therefore matches its stored id only
against the Android 12+ list of the DPC's own networks; on Android 8 to 11 it stays
pending and reported. Within that boot, a tracked network under the same id
counts as the same, still wanted network only when its id was also issued in the
current boot; a number match with any other tracked network keeps the removal
pending and reported.

Each pending removal is its own record, with its own identity (a sequence
number handed out once) and the boot its id was issued in. A new removal is
only ever appended: it never replaces or merges with an earlier record, even
one with the same SSID, id and security (the only exception is an exact copy
from the same known boot, which is that record). Each record is removed only by
its own evidence (its own listing match, or its own current-boot id), and
forgotten by its identity alone. Records written by an earlier build are given
an identity each the first time they are read.

A tracked network that went missing and is listed again on Android 8 to 11,
where its id was not recorded in the current boot, is not proven the DPC's: it
is recorded `unverified` with the code `wifi:readback-unproven`. This is not
final. A later read that proves it (the id
recorded in the current boot, or the Android 12+ list of the DPC's own networks,
for example after an OS upgrade) records it saved again. It is never removed on
that basis: when a document drops it, it becomes a pending removal that only the
Android 12+ list can confirm, and it is reported until then. An unreadable list
proves nothing either way, so a network that was missing or unproven stays
`wifi:readback-unproven` through it: a later Android 8 to 11 list showing the SSID
under another id never turns it into `wifi:owned-elsewhere`.

Nor is `wifi:owned-elsewhere` final against conclusive evidence: on Android 12 and
later, when the DPC's own list shows the SSID, the network is the DPC's and is
recorded saved under that id. On Android 8 to 11 it stays `wifi:owned-elsewhere`
and is never removed.

A replacement the platform refuses to save keeps the old network and its pending
record as they were. No removal path ever touches a configuration the DPC did not
create (see below).

#### Another app's network is never removed

Android keeps one saved configuration per SSID and security type, and remembers
which app created it. When the DPC saves a network that the setup wizard (or any
other app) already saved, the platform updates that configuration in place and
keeps its creator. Earlier builds then removed it and saved it again so that the
DPC would own it (a "takeover"). That cannot be made safe: the old configuration
has to go first, and every way the re-save can fail or differ (a refused save,
IP or proxy settings the DPC cannot always read) leaves the tablet with less
working Wi-Fi than it had. So there is no takeover:

- **The DPC never removes a configuration it did not create.** Not when saving,
  not when a document drops the network (it is only no longer tracked), and not
  when the network changes security type (the other app's old configuration
  stays).
- The configuration is kept as it is (with the document's password saved into
  it), enabled for auto-join, and reported `wifi:owned-elsewhere`. That is a
  **warning, not a failure**: the network counts as saved, health lists it with
  that code, and every policy pass's read-back repeats it.
- **Proof of creation.** Android 12 and later: the DPC's own list
  (`getCallerConfiguredNetworks`) carries the id. Android 8 to 11 have no such
  API: a save is the DPC's own when a readable saved list taken just before the
  add did not carry the returned id and one taken just after does (Android issues
  a new id only for a new configuration), or when the DPC recorded that SSID and
  security as its own creation under the same id the add returned (an update
  keeps the creator; a record is never proof for another id). Android 10
  and 11 list nothing without location access, so there a first save of a
  network another app already saved is always `wifi:owned-elsewhere`.

What keeps such a network alive is the package side, next.

#### Setup packages that own a network stay visible

Android deletes every network an app saved when that app is hidden, disabled or
uninstalled (`WifiServiceImpl` drops them with the package). This is what took a
classroom tablet offline in a drill: its network had been saved by the setup
wizard, and the kiosk policy hid the wizard as an escape surface after setup.

So a policy pass never hides, disables or suspends a setup or provisioning
package (the Google setup wizard, managed provisioning, the AOSP setup stub,
Samsung's setup wizard) while a saved network the DPC did not create may exist.
It keeps the package visible instead, logs `apps:kept-network-owner`, writes it
to the audit log when that starts, and lists it in the `errors` of a document
apply (a warning: it never fails the apply). The LIGHT profile's selection goes
through the same check. The decision:

| Android | The setup package may be hidden only when |
|---|---|
| 12 and later (API 31+) | The whole saved list (`getConfiguredNetworks`) and the DPC's own list both read, and every saved network is the DPC's own. An unreadable or empty whole list keeps the package visible. |
| 8 to 11 (API 26–30) | Never. No API names a creator, and what the DPC recorded cannot rule out a network another app saved that the DPC never tracked, so the package always stays visible and every pass reports the warning. |
| Every release | A tracked network reported `wifi:owned-elsewhere` or `wifi:readback-unproven` keeps the package visible. |

The cost is containment: in kiosk mode the wizard stays visible (Lock Task still
keeps it from being navigated to). Connectivity wins because a kiosk the
administrator can no longer reach cannot be repaired remotely. The next pass
whose check passes hides the package again; nothing has to be re-sent.

#### Every code is reported

A document apply reports every Wi-Fi code in the result's `errors`. A warning
(`wifi:owned-elsewhere`) keeps the `wifi:networks` step and the document's other
steps going. An error (`wifi:save-failed`, `wifi:remove-failed`,
`wifi:store-failed`) stops the apply as before, and the warnings of that pass are
still listed next to it: a failed save never hides an owned-elsewhere network,
and neither does an unexpected failure later in the pass (`wifi:failed:*`).

A configuration the DPC cannot prove it created never enters a removal record.
A pending removal written by an earlier build carries no ownership provenance:
it is removed only once a listing confirms it, never by its id alone, and stays
pending (`wifi:remove-pending`) until then.
The kiosk settings sheet saves through the same installer, so it never removes
another app's configuration either.

**A network a teacher adds on the tablet stays outside the set too.** The kiosk
settings sheet (⚙, after the administrator PIN) saves a network through the same
Device Owner gateway: owned by the DPC, enabled for auto-join, read back by SSID,
password never kept. It is recorded as added on the device, so re-applying a
document (including an older export) never deletes a network someone added at
school, and `get-policy` does not export it. `get-policy` says so: its result
carries `wifi-networks-outside-document=<n>` (the QR network plus the ones added
on the device) and a `wifi-note`. To bring such a network under the document,
list its SSID with a password. If the sheet saves an SSID the document or the
QR code already manages, it stays managed the way it was.

**The password is write-only.** The device keeps no Wi-Fi password: only
Android's Wi-Fi store holds it. So:

- `get-policy` exports each network with `ssid`, `security` and `hidden`, never a
  password;
- **unchanged**: a network without `password` must already be saved with the same
  SSID, security and hidden flag, and still be there (health: saved or
  unverified), and is left exactly as it is. Re-applying an export is therefore
  `unchanged`. A network that failed to save or went missing needs its password
  again;
- **replace**: a network with `password` is saved with it every time, even when the
  SSID is already saved (the device cannot compare passwords it does not keep).
  This is how a password is changed;
- a network without `password` that is new, or whose security or hidden flag
  differs from the saved one, is refused with
  `wifi:networks:password-required:<index>`; an open (`NONE`) network takes no
  password and is saved or kept as is.

Passwords never appear in a log line, the audit log (it names the SSID), the
health report (SSID and state), a shell result or an error code (codes name the
list position, for example `wifi:networks:password-length:1`). On the device a
password is held as a `char[]` and overwritten once the network is saved; the
JSON text the shell bridge received is an immutable string the runtime frees on
its own.

**Not in a fleet policy.** `wifi` exists only in `$defs/localPolicy`. A fleet
policy is signed but not encrypted, and the server stores and relays it, so a
Wi-Fi password in it would sit in cleartext on the server and in every relay.
`dg.py fleet-body` leaves `wifi` out, and the console parity entry
(`writer:setWifiNetworks`, `doc:wifi.networks`) is local only. A fleet that needs
networks can carry them in the enrolment QR code.

**Where the password comes from.** A policy file never holds a Wi-Fi password;
the tools refuse a literal `password` in a file. Each protected network names its
source instead, and the tool fills `password` in memory just before sending:

```json
{"wifi": {"networks": [
  {"ssid": "School-Staff", "security": "WPA", "passwordEnv": "DG_WIFI_STAFF"},
  {"ssid": "School-Lab", "security": "SAE", "hidden": true, "passwordPrompt": true},
  {"ssid": "School-Guest", "security": "NONE"}
]}}
```

- `passwordEnv`: an environment variable your secret manager filled (scripted use);
- `passwordPrompt`: asked on the terminal without echo;
- neither: sent without a password, which keeps the saved network unchanged.

`tools/dg.py apply FILE` reads the passwords, then sends the document over the adb
shell's standard input, the way it sends the PIN, so no password is on a command
line of the computer. On the device, `content call` holds the document as an
argument for the length of the call, as it does the PIN.

In a QR code, `provisioning_payload.py --policy FILE` resolves the same file, and
every protected network needs `passwordEnv` or `passwordPrompt` (a QR code saves
networks new). Without a policy file, repeat `--wifi-network`:

```powershell
$env:DG_WIFI_STAFF = '...'   # from your secret manager
py tools\provisioning_payload.py ... `
  --wifi-network "ssid=School-Staff,security=WPA,password-env=DG_WIFI_STAFF" `
  --wifi-network "ssid=School-Lab,security=SAE,password-prompt,hidden"
```

The password then travels in the QR code exactly as the provisioning network's
does: the payload is an owner-only file, the summary reports
`"wifiPasswordEmbedded": true` and lists `wifiNetworks` by SSID, and the QR image is a
credential. The networks go inside `dg.policy`, so they count against its
1200-character budget and the 1800-byte payload limit. On the device the seed saves
them during setup; a platform that refuses one does not stop setup, and health
reports it.

Notifications, Overview and the keyguard always stay off in lock task. A
section that is absent is left exactly as it is; a value equal to the stored
one is not written again, so applying the document `get-policy` returned
changes nothing. Rejections come back as `code=invalid-policy` with
`errors=<code>:<JSON pointer>` (schema) or a section-specific code from the
console rules. The document's values are never echoed.

- `filter:familyDns:home-filter-enabled` means the full home filter blocks
  enabling the light filter.
- `filter:familyDns:needs-home-filter-off-first` means the full home filter is on
  and the document asks to turn it off and enable the light filter together.
  Both `validate-policy` and `apply-policy` refuse the document before writing
  any settings and return localized instructions in `detail`. Apply a first
  document with `"homeFilter": {"enabled": false}` and wait for the device to
  verify that the home filter is off. Then send a separate document with
  `"filter": {"familyDns": {"enabled": true}}`.

Sections apply in a fixed order, and a refused step stops the steps after it:
a pause, the profile and family filter, the home filter, the system controls,
pins, update window, FRP, schedule, exemptions, language and Wi-Fi networks (then one verified
pass for all of them), apps, the kiosk, and last `protection: on`. Each goes
through the console's own writer and audit line, with the shell PIN as the
authority. Maintenance windows are deliberately not in the document, because they
are bounded in time; open them with the `maintenance` method. Arabic and Russian
screens are prepared (language-agnostic keys, label maps, the RTL switch) but
not shipped: the build refuses a partial translation of the console strings,
so they come with a complete one.

Apply from PowerShell (the document is base64-encoded so no quoting survives
the device shell):

```powershell
$json = Get-Content -Raw -Encoding UTF8 .\school-policy.json
```

```powershell
adb shell content call --uri $uri --method validate-policy --extra "policy-b64:s:$(B64 $json)"
```

```powershell
adb shell content call --uri $uri --method apply-policy --extra "pin:s:$pin" --extra "policy-b64:s:$(B64 $json)"
```

To start from the device's current state, save `get-policy`'s `policy-b64`,
decode it, edit it, and apply it.

### What students see in a site kiosk

- The navigation bar is hidden (it does nothing in lock task); the status bar
  stays unless `statusBar` is `false`. A swipe from the edge shows the bars
  briefly.
- The tile screen shows a large clock and date, the battery level, the title,
  and one large rounded card per site with its icon, in a responsive grid, in
  light or dark mode.
- A thin progress line while a page loads. When a site cannot load (no
  network at start, a network error, an HTTP 5xx on the page itself, or 45 s
  with nothing on screen) a full-screen "אין חיבור לאינטרנט – קראו למורה"
  ("No internet connection – please call your teacher") with a large
  "לנסות שוב" button; it retries by itself when the network returns, and backs
  off from 5 s to 60 s while the network is up but the site is not. A page
  already on screen stays when the network drops, under a small "no internet"
  banner. See [No internet](kiosk-mode.md#no-internet).
- A short friendly notice when a link leads outside the allowed sites.
- Sign-ins survive app restarts and reboots: cookies are flushed to disk. They
  end with the lesson: the "End lesson" button and the nightly clear (see
  [Classroom switches](#classroom-switches)), unless `sessionReset` is `off`.
- Page alerts appear as an in-app notice; confirmations as an in-app dialog;
  camera, microphone and location requests are refused; no system dialog
  reaches the student screen.
- Next to the clock, a small settings icon (⚙) that only asks for the administrator
  PIN; the network status (connected / no network) next to the battery. See
  [Administrator settings inside the kiosk](kiosk-mode.md#administrator-settings-inside-the-kiosk).
- The administrator corner (seven taps within 3 s in the 56 dp top corner on the side the text
  starts from: top-right in Hebrew) works on every screen and in every header
  mode.

### Example: the two school sites, from PowerShell

Keep the PIN in Windows Credential Manager (generic credential
`DeviceGuard/SM-X230/admin-pin`) and read it into a variable, so it never lands
in a file or in the PowerShell history:

```powershell
Add-Type -Namespace DG -Name Cred -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool CredRead(string target, int type, int flags, out IntPtr cred);
[DllImport("advapi32.dll")] public static extern void CredFree(IntPtr cred);
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment;
  public long LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist;
  public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
public static string Read(string target) {
  IntPtr p; if (!CredRead(target, 1, 0, out p)) throw new System.ComponentModel.Win32Exception();
  try { var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
        return Marshal.PtrToStringUni(c.CredentialBlob, c.CredentialBlobSize / 2); }
  finally { CredFree(p); } }
'@
$pin = [DG.Cred]::Read('DeviceGuard/SM-X230/admin-pin')
function B64([string]$s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
$uri = 'content://com.example.lockdowndpc.shellkiosk'
```

Store the two sites with Hebrew labels and lock, in one call:

```powershell
adb shell content call --uri $uri --method set-multi-site --extra "pin:s:$pin" --extra "site1-label-b64:s:$(B64 'מעקב למידה')" --extra "site1-url:s:https://maakav-lemida.com" --extra "site2-label-b64:s:$(B64 'קידום קריאה')" --extra "site2-url:s:https://kidumlemida.com" --extra "extra-origins:s:https://kvofzfquirmrvuvmyceu.supabase.co" --extra lock:b:true
```

Add an installed reading app as a third tile (`appN-package`, optional
`appN-label` or `appN-label-b64`; up to four, six tiles in total). Like the
sites, `set-multi-site` replaces the whole tile list, so a call without `app`
extras removes the app tiles. The `status` method lists them as
`appN-package` / `appN-label`:

```powershell
adb shell content call --uri $uri --method set-multi-site --extra "pin:s:$pin" --extra "site1-label-b64:s:$(B64 'מעקב למידה')" --extra "site1-url:s:https://maakav-lemida.com" --extra "site2-label-b64:s:$(B64 'קידום קריאה')" --extra "site2-url:s:https://kidumlemida.com" --extra "extra-origins:s:https://kvofzfquirmrvuvmyceu.supabase.co" --extra "app1-package:s:org.example.reader" --extra "app1-label-b64:s:$(B64 'ספרייה')" --extra lock:b:true
```

A browser, a store, Settings, a social app, or an app that is not installed is
refused with `invalid-configuration` and an `errors` code such as
`app:essential-system-component` or `app:not-installed`; nothing is stored.

Check, unlock and lock again:

```powershell
adb shell content call --uri $uri --method status
```

```powershell
adb shell content call --uri $uri --method unlock --extra "pin:s:$pin"
```

```powershell
adb shell content call --uri $uri --method lock --extra "pin:s:$pin"
```

```powershell
Remove-Variable pin
```

The base64 strings contain no spaces, so the PowerShell form needs no inner
quoting. From a UTF-8 bash shell (macOS, Linux, Git Bash) the plain Hebrew
labels work too; quote each extra once for the device shell, because `adb
shell` joins its arguments into one command line:

```bash
adb shell "content call --uri content://com.example.lockdowndpc.shellkiosk --method set-multi-site \
  --extra pin:s:$PIN \
  --extra 'site1-label:s:מעקב למידה' --extra site1-url:s:https://maakav-lemida.com \
  --extra 'site2-label:s:קידום קריאה' --extra site2-url:s:https://kidumlemida.com \
  --extra extra-origins:s:https://kvofzfquirmrvuvmyceu.supabase.co --extra lock:b:true"
```

`status` prints every label twice, as text and as `siteN-label-b64`; decode the
second in PowerShell with
`[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<value>'))` when
the console shows the Hebrew garbled.

The same security note applies as for `shellpin`: the PIN is briefly visible in
the device's process list while the call runs.

## Prove Device Owner took effect

Never report an enrolment as successful because the wizard finished. Confirm all
three:

1. **The platform's record**, over ADB while it is still available:

   ```bash
   adb shell dumpsys device_policy | sed -n '1,40p'
   ```

   A provisioned device shows a device owner entry naming the Maakeh
   package and `LockdownAdminReceiver`. On builds that support it,
   `adb shell dpm list-owners` prints the same fact more compactly.

2. **The console.** Open Maakeh. The status surface reads
   `isDeviceOwnerApp` directly, so it shows ownership rather than an assumption.

3. **A verified policy apply.** After Android 12+ QR enrolment, check the
   baseline before changing policy in the console. Confirm the status reads
   **Protection is active and verified**. In Device Health, check that
   **Policy verification** reads **Verified against the platform** and that
   **Last reconciliation** shows **Result: Verified** and a **When** timestamp.
   The clipboard export includes the latest trigger. Once protection is on,
   a later pass such as `device-admin-service-started` can replace the
   `provisioning-compliance` record. The result and timestamp describe the
   most recent pass. For other enrolment methods, apply
   the intended protection profile before checking the console. Investigate
   a failed verification before handing over the device. Confirm the
   Settings factory-reset option is unavailable. See
   [the recovery section](#recovering-a-device-with-the-wrong-component-or-identity).
   On production builds, the baseline disables USB debugging. Use the console
   for policy evidence and Settings for the factory-reset check.

An enrolment that satisfies 1 and 2 but not 3 is an OEM policy problem on a
correctly owned device. Record which restriction failed before continuing; that
is exactly the per-model evidence the OEM matrix work needs.

## When provisioning fails halfway

A half-provisioned device is not a running device. Do not hand it over, and do
not try to repair it in place.

| Symptom | Likely cause | Action |
| --- | --- | --- |
| Wizard cannot download the APK | Download location unreachable, HTTP redirect, captive portal | Fix the host and network; re-scan. The URL must be clean HTTPS end to end. |
| "Package checksum does not match" or a signature error | The URL serves an APK signed with a different key, or `--signer-sha256` was wrong | Rebuild the payload with `--apk` so the digest is read from the artifact. |
| Wizard installs the DPC but does not hand over | The APK lacks a provisioning handler, fully managed mode is unavailable, or the compliance callback could not verify the baseline | Check the APK version and capture `adb logcat` where available. If the console opens, record its policy error. Factory reset before retrying; a failed compliance pass may already have blocked the Settings reset entry. |
| Setup finished, then the device must be wiped | Compliance passed, so the baseline, including `DISALLOW_FACTORY_RESET`, is in force | The Settings reset entry is disabled. Use the model's recovery-mode wipe; see the recovery section below. |
| "Already provisioned" / owner already set | The device was not fully wiped | Factory reset. |
| Enrolment ends with no management consent screen | Wizard was already completed once | Factory reset. |
| Device reboots into the wizard repeatedly | Encryption or wizard step interrupted | Factory reset; do not use `--skip-encryption` as a workaround. |

After any failure: factory reset, then start Runbook A from step 1. Once the
compliance step has applied the baseline, the Settings reset entry is
disabled even if setup failed afterwards, and only the recovery-mode wipe
works — see the recovery section below. Keep the failure in
the enrolment record — the pattern across models is the deliverable
of the OEM matrix, not noise.

## Recovering a device with the wrong component or identity

There is no supported operator-side transfer of Device Owner to a different
application. Maakeh implements no ownership transfer, and Android will not
let an external tool reassign it.

- **Wrong application ID (pilot enrolled where production was intended, or the
  reverse).** These are different applications to Android. There is no in-place
  migration. Factory reset and re-provision with the correct payload.
- **Wrong component string that still provisioned.** Only a component that
  resolves can become the owner, so this normally appears as a failed
  provisioning, handled above.
- **Right identity, wrong policy.** Not a provisioning problem. Fix it in the
  console with an authenticated administrator session.
- **Maakeh is the owner but the device must be released.** Maakeh
  implements no self-removal: there is no ownership transfer, no
  `clearDeviceOwnerApp` and no remote wipe in this codebase. Releasing a device
  is a wipe.
- `adb shell dpm remove-active-admin …` only works for test-only builds. A
  release-signed Maakeh will refuse, by design: an active kiosk that ADB
  could dismantle would not be a kiosk.

**Wiping an already-managed device is harder than wiping a fresh one.**
Maakeh enforces `DISALLOW_FACTORY_RESET` on every profile, pilot included, so
once protection has been applied the Settings reset entry is gone. The remaining
path is the bootloader/recovery wipe for that model, entered with the hardware
key combination. `DISALLOW_SAFE_BOOT` is enforced as well, so Safe Boot is not
an escape either. This is deliberate: a device a student can reset is not a
managed device. Budget for it in the enrolment plan — the recovery-mode
procedure is model-specific and belongs in the per-model record.

Before any wipe, confirm the Google account state. Factory reset protection can
lock a wiped device until the previously signed-in account is re-entered, which
turns a five-minute recovery into a support case.

## What is proven and what is not

Proven by `tools/test_provisioning_payload.py` (JVM-free Python unit tests):
payload structure and key set, digest normalisation across hexadecimal and
Base64, every refusal path, the environment-variable-only handling of the Wi-Fi
passphrase, the restricted file mode when a passphrase is embedded, and the
non-zero exit on validation failure. `tools/test_manifest_permissions.py` checks
the exported provisioning handlers, their intent filters and their permission.

Not proven anywhere in this repository: that a printed QR scans on any specific
OEM setup wizard, that the wizard completes both provisioning callbacks on
Android 12 or later, that the download location is reachable from a device
before policy exists, and that a provisioned device then reports a verified
policy apply. Those are hardware acceptance items and they
belong to the physical validation gate in
[`docs/production-roadmap.md`](production-roadmap.md).

Official references: [provisioning a fully managed device](https://developer.android.com/work/dpc/provisioning),
[QR-code provisioning extras](https://developer.android.com/reference/android/app/admin/DevicePolicyManager),
and [building a DPC](https://developer.android.com/work/dpc/build-dpc).
