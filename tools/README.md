# Signed update publisher

The normal pilot publication path is the protected workflow described in
[`../docs/pilot-release-automation.md`](../docs/pilot-release-automation.md).
The tools in this directory remain independently runnable, and the workflow
composes the same fail-closed commands rather than replacing their checks.

`plan_pilot_release.py` verifies the committed channel configuration, public
P-256 key, current signed envelope, candidate APK identity and exact signer. It
requires a strictly higher `versionCode` and emits only validated, line-safe
release names and workflow outputs. It never reads private key material.

`publish_update.py` creates the compact, signed JSON envelope consumed by the Maakeh updater. It reads package and version metadata from the APK with `aapt2`, calculates SHA-256 and size by streaming the file, and asks OpenSSL to sign only the canonical payload with `SHA256withECDSA`.

For the remote-test lab build, pass `--remote-test`. It replaces the release
hardening check, which refuses lab APKs. Instead it requires the `.remotetest`
package, a non-debuggable APK, and an embedded update channel bound to the
approved metadata key. `remote_test_channel_check.py` exercises the remote-test
build switch and this path end to end with throwaway keys. See
[`docs/secure-updates.md`](../docs/secure-updates.md#remote-test-channel).

The tool requires Python 3, OpenSSL, Android SDK Build Tools (`aapt2` and `apksigner`), and a working Java runtime for `apksigner`. Set `JAVA_HOME` when Java is not available system-wide.

The EC private key must live outside the repository. The tool never copies it into the envelope, prints it, or passes its contents on the command line. Do not generate or store production keys in this directory.

Example using an existing external key:

```bash
./tools/publish_update.py \
  --apk /secure/releases/device-guard.apk \
  --apk-url https://updates.example.test/device-guard.apk \
  --expected-package il.co.shalommaman.deviceguard \
  --expected-signer-sha256 25507e47f49cbacc8cad66ee4967b2bae3f22bbd26fbb4587e9326626669014b \
  --private-key /secure/offline/device-guard-update-ec.pem \
  --expected-metadata-key-sha256 APPROVED_PUBLIC_KEY_DER_SHA256 \
  --output /secure/releases/update-envelope.json
```

For an encrypted EC key, put the passphrase in an environment variable and pass only its name:

```bash
# Inject DEVICE_GUARD_UPDATE_KEY_PASSWORD through the operator's secret manager first.
./tools/publish_update.py \
  ... \
  --key-passphrase-env DEVICE_GUARD_UPDATE_KEY_PASSWORD
```

The tool never reads or prints the variable value; it gives OpenSSL the `env:` reference. Without `--key-passphrase-env`, OpenSSL receives an explicit empty passphrase, so an encrypted key fails immediately instead of waiting for an unavailable TTY prompt.

Safety defaults:

- only clean HTTPS APK URLs are accepted;
- APK identity is extracted rather than supplied by the operator;
- the extracted application ID must equal `--expected-package`;
- `apksigner` must report exactly one signing-certificate digest, equal to `--expected-signer-sha256`;
- the public key derived from the metadata private key must match the approved
  `--expected-metadata-key-sha256` used by the production build;
- APKs over the client's 100 MiB limit are rejected;
- envelopes expire after 30 days by default and cannot exceed 90 days;
- existing output is not replaced unless `--force` is explicit;
- output is written atomically and can never target the APK or private key.

The payload is canonical compact JSON with sorted keys. `payload` and its DER ECDSA `signature` are URL-safe Base64 without padding, matching `UpdateEnvelopeVerifier`.

## Locale parity

`check_locale_parity.py` compares `values/strings.xml` against `values-iw/strings.xml`
and fails on a missing key, a mismatched format placeholder, a missing plural
category, an English value left in the Hebrew file, or a Hebrew value in the
English default. It reads `strings.xml` and nothing else, so a feature that
ships its own resource file carries its own parity test on the JVM instead —
see `SystemPolicyLocaleParityTest`, `MaintenanceStringsParityTest`,
`SystemAppInventoryStringsParityTest`, `ManagementIdentityStringsParityTest` and
`DeviceHealthStringsParityTest`.

## Self-update drill

`update_drill.py` rehearses and records the offline half of a real signed
self-update. It proves that the installed and candidate APKs form a legal
in-place update pair — identical application ID, identical signing certificate,
strictly higher `versionCode` — and that the published envelope satisfies the
same rules the device applies in `UpdateEnvelopeVerifier` and
`SecureUpdateManager`: ECDSA P-256 over the canonical payload, the approved
metadata public-key fingerprint, APK hash and size, package identity, exact
version binding, an HTTPS-only URL, and the replay floor.

It refuses a downgrade, a replayed older envelope, a signer change, and an
envelope whose metadata does not match the APK it points at. The result is a
machine-readable drill record plus a PASS/FAIL summary that lists which checks
ran and which could not be performed here — a check that was skipped is never
reported as passed, and a run with skipped checks is `INCOMPLETE` rather than
`PASS`.

The on-device half of the drill cannot be automated from this repository and is
documented in [`../docs/update-drill.md`](../docs/update-drill.md). ADB must
remain the working recovery path until that half has been completed on hardware.

## Device Owner provisioning payload

`provisioning_payload.py` builds and validates the QR/NFC provisioning payload
for a Device Owner enrolment: the administrator component, the download
location, the package checksum, and the optional network and locale extras. It
refuses a non-HTTPS download location, a malformed component name and an invalid
checksum, and it never takes a Wi-Fi password on the command line — only a
no-echo prompt (`--wifi-password-prompt`) or the name of an environment variable
to read, exactly as `publish_update.py` does for the key passphrase.
`--pilot-channel` and `--github-release TAG` fill the component, signer and
download location from the committed pilot channel and a published release,
`--kiosk-policy FILE` adds the initial kiosk profile as `dg.kiosk.*` admin
extras, `--policy FILE` adds a whole local policy document (kiosk, apps, filter,
controls, update window, FRP) as one `dg.policy` extra, and `--qr-png FILE` renders and reads back the QR image with the pinned
`segno` dependency in `requirements-provisioning.txt` (BSD-3-Clause). The
classroom switches travel as `dg.class.*` extras: `--device-name`, or
`--name-prefix` with `--count N` (or a ticket file) for a numbered batch. The
operator runbook is
[`../docs/provisioning.md`](../docs/provisioning.md).

## Managing a tablet from the computer: `dg.py`

`dg.py` changes a tablet without a tap on it, over ADB and the PIN-guarded shell
bridge (`content://<applicationId>.shellkiosk`):

```powershell
py tools\dg.py status
py tools\dg.py get --out class.json
py tools\dg.py apply class.json
py tools\dg.py add-site "ספרייה" https://library.example.org
py tools\dg.py add-site "ספרייה" https://library.example.org --unlocked
py tools\dg.py --all status
py tools\dg.py remove-site "ספרייה"
py tools\dg.py lock
py tools\dg.py unlock
py tools\dg.py -s SERIAL set-pin
```

- The administrator PIN is read from Windows Credential Manager or the macOS
  Keychain, under `DeviceGuard/<model>/admin-pin` (for example
  `DeviceGuard/SM-X230/admin-pin`). Store it once with
  `cmdkey /generic:DeviceGuard/SM-X230/admin-pin /user:deviceguard /pass` (Windows asks
  for the value) or `security add-generic-password -s DeviceGuard/SM-X230/admin-pin
  -a deviceguard -w` (macOS asks). On Linux and in CI, a secret manager fills
  `DG_ADMIN_PIN`.
- `dg.py` sends the PIN over the adb shell's standard input. It is on no command
  line, never printed and never written to a file.
- `set-pin` requires `-s SERIAL` and sets the first PIN of the selected tablet
  from that credential. The recovery code goes into the credential store as
  `DeviceGuard/<model>/<serial>/recovery-code`.
- `apply` runs `validate-policy` first, so a broken file costs no PIN attempt.
  `add-site` and `remove-site` read the device's own document and send back only
  the changed kiosk section. They preserve an existing multi-site kiosk's look
  and lock state. When the kiosk is `OFF`, `add-site` creates a multi-site kiosk
  and locks the tablet immediately by default. Add `--unlocked` to create it
  without locking the tablet.
- `-s SERIAL` picks one of several connected tablets. Put `--all` before a local
  adb command to run it sequentially on online, authorized devices from
  `adb devices -l`. Each operation uses that listing's transport ID. A missing,
  ambiguous or disconnected transport fails only its own operation. Result lines
  on stderr number the eligible rows in listing order and use fixed diagnostics.
  The command exits nonzero if any operation fails or there are no eligible devices.
- Use `-s SERIAL apply FILE` for a policy with a Wi-Fi section, which can replace
  or remove saved network credentials.
- `--all` and `-s` / `--serial` are mutually exclusive. `--all get` writes each
  policy to stdout. Use `-s SERIAL get --out FILE` to save an individual policy.
- `--package` overrides the application ID (the default is
  `il.co.shalommaman.deviceguard`, and the pilot ID when that is not installed).

### Remote enrolment over USB, with no QR code (remote-test build)

Where QR provisioning cannot work (for example, a school filter that breaks the
setup wizard's connectivity check), a remote-test device can be enrolled over USB:
factory reset, finish the setup wizard, then `adb install` the remote-test APK and
run `adb shell dpm set-device-owner
il.co.shalommaman.deviceguard.remotetest/com.example.lockdowndpc.admin.LockdownAdminReceiver`.
On a filtered network, run `adb shell settings put global captive_portal_mode 0` *before*
joining Wi-Fi. A network that has already gone partial is marked
`NO_INTERNET_PERMANENT`, and only a reboot clears that. Then:

```powershell
py tools\dg.py -s SERIAL enrol-remote --extras C:\private\tablet-extras.json
py tools\dg.py -s SERIAL remote-status
```

- `--extras` is a JSON object with the same `dg.remote.*` admin extras a QR code carries:
  `dg.remote.v`, `server`, `root`, `ticket`, and optionally `tls` and `fleet`. It holds the
  one-use ticket, so keep it out of the repository. `dg.py` sends it over stdin and never
  prints it.
- The device runs the same checks as QR provisioning. It must be the remote-test build and
  the device owner, unlocked, and must not have chosen a mode yet: a device with a local
  PIN refuses `local-mode`. Do not run `set-pin` first.
- In remote mode, on-device administration is the offline admin code and the recovery
  code. `dg.py status` and `remote-status` keep working over USB. PIN commands refuse.
- `remote-status` shows the last successful sync, the last attempt and its code
  (see `RemoteSyncDiagnostics`).

The remote path is a signed fleet policy, built offline: `dg.py fleet-body
class.json` prints the part of a local document a v1 fleet policy carries, for
`fleet_admin.py policy --body`. The server only relays the signed envelope
(ADR 43). The kiosk is carried as is, `locked` and `wifiAccess` included: a
fleet kiosk is entered unless it says `locked: false`. Its local-only fields
(`adminControls`, `brightness`, `volume`) are left out and listed. The light filter (`filter`) and
`profile` are carried too; `fleet-body` refuses `profile: light`, which the
device would refuse (`remote-light-unsupported`).

### The remote path in one command: `dg.py fleet`

```powershell
# The key passphrase, for this shell only (never saved):
$env:DG_POLICY_KEY_PASS = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Key passphrase')).Password
py tools\dg.py fleet push class.json        # fleet body, review, sign, upload
py tools\dg.py fleet status                 # what each tablet reported back
```

`fleet push FILE` takes the same local document as `dg.py apply`:

1. It builds the fleet body (`fleet-body`), lists the sections a v1 fleet
   policy cannot carry and leaves them out.
2. It shows the field diff against the latest policy the admin API reports for
   the fleet and any different latest versions held for the targets. When the
   API returns a version and envelope digest without its document, supply the
   signed file with `--previous FILE`. The tool checks the file against the
   server's digest. Review requires a server document or digest for the latest
   version. A first push has an empty baseline.
3. Additions, edits and removals under `kiosk` require `--allow-kiosk`.
   Changes under `filter` or `homeFilter` require `--allow-network`. The
   signed audit note records the approvals alongside any `--audit-note`
   text. `--yes` skips the general confirmation only.
4. It calls `fleet_admin.py policy` in-process with its schema, enrolment,
   ADB drill and contract fixture key checks. Before uploading, it verifies
   that the signed payload matches the review, including the policy and
   target IDs, and checks that the server policy records are still current.
   It signs exactly one version above the reviewed fleet version (version 1
   on the first push). It sends the verified envelope to
   `POST /v1/admin/documents/fleet-policy` for relay (ADR 43). If the server
   already holds that version or a higher one, run `fleet push FILE` again
   to review the current policies.

The signing inputs live in `fleet.json`, in the user's config folder
(`%APPDATA%\DeviceGuard`, `~/Library/Application Support/DeviceGuard`, or
`$XDG_CONFIG_HOME/DeviceGuard`); `--config` names another one. It names files and
an environment variable only, never a secret, and an unknown key is refused.
Relative paths are relative to `fleet.json`. Every key has a command-line option
of the same `fleet_admin.py` name that overrides it:

```json
{
  "serverUrl": "https://admin.example.invalid",
  "fleetId": "class-fleet",
  "privateKey": "E:/OWNER-KEYS/fleet-policy.pem",
  "keyPassphraseEnv": "DG_POLICY_KEY_PASS",
  "keyset": "keyset.json",
  "rootPublicKey": "root.pub.pem",
  "keySetVersion": 1,
  "deviceIds": ["<deviceId>"],
  "enrolmentRecords": ["records/<deviceId>.json"],
  "inventory": ["inventory.json"],
  "attestationRoots": "roots.pem",
  "revocationList": "status.json",
  "expectedPackage": "il.co.shalommaman.deviceguard",
  "expectedSignerSha256": "<APK signer sha256>",
  "drillEvidence": "drill.json"
}
```

`--audit-note` and `--previous` are per push. Use `--version` to assert
the expected next version, which must equal the reviewed fleet version plus one.

- Every target needs an enrolment record that `fleet_admin.py`'s verifier
  accepts (`enrolmentRecords` with the trust inputs). `push` checks them before
  the review and refuses otherwise. To sign anyway, pass `--allow-untrusted` on
  the command line; `fleet.json` refuses an `allowUntrusted` key. `push` then
  prints a loud warning naming the untrusted tablets, and the owner must type
  their number at the terminal: `--yes` never answers that, and with no terminal
  it refuses. `fleet_admin.py` names them in the signed audit note, and the state
  file gains an `audit` entry (`allow-untrusted`, the UTC time, the fleet, the
  policy version and the number of untrusted devices).
- A target the server does not know (`404 device-unknown`) is refused before
  the review: the tablet must be enrolled first, and `py tools\dg.py fleet status`
  lists the tablets the server knows.

- The server URL comes from `--server`, `DG_FLEET_SERVER_URL` or `serverUrl`:
  `https://host[:port]`, or `http://` to a loopback address only.
- The admin token is read from Windows Credential Manager or the macOS Keychain
  as `DeviceGuard/fleet/admin-token` (`--token-name` or `tokenName` changes the
  name). Save it once with `py tools\dg.py fleet set-token`, which asks with no
  echo. On Linux and in CI, a secret manager fills `DG_FLEET_ADMIN_TOKEN`. The
  token goes only into the `Authorization` header; it is never printed, logged
  or written to a file, and no redirect is followed.
- Routine `push`, `upload` and `status` use a token of the server's
  `fleet-upload` scope for this one fleet. It can upload that fleet's signed
  policies and read its device list, device status and latest policy, and
  nothing else. Issue it on the server machine and save it on this PC:

  ```sh
  python -m device_guard_server issue-credential --db /path/to/private/state.sqlite \
    --fleet-id <fleet> --scope fleet-upload --label owner-pc-fleet-upload
  ```

  then `py tools\dg.py fleet set-token` (paste it at the hidden prompt and clear
  the terminal). Each command asks `GET /v1/admin/credentials/self` first, before
  anything is signed: a `read` or `command` token cannot upload (`status`
  accepts them), a token for another fleet is refused, and the server's
  all-fleet bootstrap token is refused unless `--bootstrap` is passed.
- **Cloudflare Access (optional).** When the admin host sits behind Cloudflare
  Access, set `"accessHost": "<admin host name>"` in `fleet.json` and save the
  Access service token once with `py tools\dg.py fleet set-access` (client ID
  `<32 hex>.access` and the secret, URL-safe, 32 to 128 characters, both asked with no echo). They are
  stored as `DeviceGuard/fleet/cf-access-id` and `DeviceGuard/fleet/cf-access-secret`
  (Linux/CI: `DG_CF_ACCESS_CLIENT_ID` and `DG_CF_ACCESS_CLIENT_SECRET`) and sent as
  `CF-Access-Client-Id` / `CF-Access-Client-Secret` only when the server URL's
  host is exactly `accessHost` (case aside) on the default https port; another
  port, a trailing dot or `--server` to any other host never receives them, and
  dg.py says so on stderr. The admin bearer token is still sent and checked by
  the server. A redirect or a non-JSON 401/403 from the edge is reported as an
  edge refusal (named as Cloudflare Access when it redirects to an Access login);
  the server's own JSON refusals keep their usual hints.
- The state file (`fleet-state.json` next to the default `fleet.json`, or
  `--state`) keeps the last signed version, its envelope path and digest, the
  server used for the review, and whether the upload succeeded. Signed envelopes
  stay under `fleet-policies/<fleetId>/` next to the state file. After a temporary
  upload failure, run `py tools\dg.py fleet upload <envelope>` with the same
  state file and server. It resends the exact bytes saved after review, with no
  new policy fetch or signing. It refuses missing or changed files and files
  without a matching state record. If the server reports a stale baseline, rerun
  `fleet push FILE` for a fresh review. If the response was lost, check
  `fleet status` for the uploaded version. To start a fresh review while the
  next version's local file still exists, archive that file first.
- `fleet status [DEVICE_ID ...]` reads `GET /v1/admin/devices/<id>` and
  `GET /v1/admin/devices/<id>/policy` (default: `deviceIds`, else every device the
  token sees). It shows the uploaded and the reported policy version, the
  `verifiedGeneration` and whether it matches, `filterStatus` and the alerts. All
  of it is device-reported, so untrusted.

## Offline fleet administration

Run `python3 tools/fleet_admin.py --help` or add `--help` after a subcommand.
It also runs on native Windows Python: private outputs (keys, recovery bundles)
are owner-only through an ACL there, because Windows has no `os.fchmod`. OpenSSL
comes from Git for Windows (`C:\Program Files\Git\usr\bin` on `PATH`).
Pass base64url values in the `--option=value` form (for example
`--device-id=<id>`, `--nonce=<nonce>`): a value may start with `-`, which a
separate argument would turn into an option.
Use an external P-256 PEM and pass only the environment variable name via
`--key-passphrase-env` for an encrypted PEM. Keep inventory, enrolment
records, credentials and signed outputs outside the checkout.

- `keyset` signs the supplied public keys and server URL with the fleet root.
  Save the displayed root fingerprint for provisioning and keep the trusted
  root public PEM for use with `policy` and `recovery`.
  Add `--offline-admin-public-key` to authorize a dedicated offline administrator
  key. To revoke it, omit it in the next higher-version keyset.
  Repeat `--server-url` (at most 3) for an ordered server list: the first is
  `serverUrl` and the primary, and the whole list goes into `serverUrls`. Only
  apps with the server list accept `serverUrls`: update every tablet's app
  before you sign a key set with more than one URL. One URL keeps the old shape.
- `tickets` and `bench-code` accept `--devices`, a JSON array of objects with
  `identityType` (`serial` or `enrollmentSpecificId`), `identity` and
  `firmwareFamily`. Supply one device for `bench-code`. The tool writes
  the credentials to `tickets.txt` or `bench-code.txt`, and saves the
  independent local identity bindings in `inventory.json`. Give the server
  only `server.json`, which contains the fleet, ticket hashes, expiry and
  use limits. The server enforces consumption and the bench attempt limit.
- `verify-enrolment` takes a downloaded `--record`, the local `--inventory`
  and the intended `--fleet-id`. Independently obtain the current Google
  hardware attestation roots (PEM bundle or JSON array of PEMs) and status
  JSON for `--attestation-roots` and `--revocation-list`. Download the
  [Google revocation list](https://android.googleapis.com/attestation/status)
  directly and preserve its local modification time if you copy it. The
  offline tool uses that time to enforce `--revocation-max-age-days` (default
  7, a positive whole number) and tolerates timestamps up to five minutes ahead.
  Refresh older copies from Google. Use the approved application ID and APK
  signing certificate digest. Verification checks the chain signatures,
  attestation challenge and revocation status.
  Expired factory attestation certificates can pass these checks.
- `policy` signs a schema-validated `--body` for the listed `--device-id`
  targets. Supply each downloaded `--enrolment-record` and the same trust
  inputs as `verify-enrolment`. `--allow-untrusted` adds the affected targets
  to the signed audit note. `--previous` accepts the operator's local
  previous envelope for a field comparison, including after key rotation.
  The tool verifies the current key set and checks that the signer is an
  approved policy key before signing.
- Before signing a policy that disables ADB or omits
  `systemControls.developer_options_and_adb`, supply `--drill-evidence`.
  Production devices block ADB by default when this field is omitted.
  The evidence is an unsigned local JSON array with one entry per firmware family.
  Each entry has `firmwareFamily`, `offline` (the JSON record from
  `update_drill.py` with verdict `PASS`), `onDevice` (`PASS`),
  and `onDeviceEvidence` (a reference to the recorded hardware observations
  for steps 0–5). The verified target's family must match a passing entry.
- `recovery --output <new-directory>` writes `recovery-code.txt` and the
  signed verifier `recovery.json` together in a private directory (mode
  `0700`, files `0600`). It refuses an existing directory and prints only
  the path to the code file. Import the code into the operator's vault.
- `reanchor` takes the current binding root fingerprint, the displayed nonce
  and the four latest issued floors. For a same-version resend, supply the
  original issued key set with `--keyset-envelope`. To also resend a policy at
  its floor, add the original issued policy with `--policy-envelope`.
  The tool verifies the key set against the current root and the policy
  against an approved policy key from that key set. Each envelope must match
  the fleet and its floor version. The tool hashes the exact decoded payload
  bytes.
  See the [re-anchor contract](../docs/remote-contract/README.md#console-re-anchor).
- `admin-code` answers the tablet's offline administrator challenge. Pass
  `--offline-admin-private-key` for the active keyset's `offlineAdminKey`,
  `--fleet-id`, `--device-id=<id>` and `--challenge "<56 characters>"`.
  Spaces and lower case are accepted. On POSIX systems the private key file
  must deny all group and other access, for example mode `0600`.
  On Windows the tool skips this check. Use Windows file permissions to limit
  access to the authorized account before running the command.
  `--minutes` takes 1 to 60 (default 30). `--scope` takes `kiosk`, `wifi` or
  `settings` and can be repeated. It defaults to `kiosk`. Only the
  20-character code reaches stdout. Type it on the tablet within 15 minutes of
  opening the challenge, and before the tablet reboots. The tablet shows no
  challenge and refuses codes while Android denies this app exact alarms
  ("Alarms & reminders"), so the window can close on time. See the
  [offline administrator contract](../docs/remote-contract/README.md#offline-administrator-code).

  ```powershell
  py tools\fleet_admin.py admin-code --offline-admin-private-key <admin.pem> --key-passphrase-env DG_ADMIN_PASS --fleet-id <fleet> --device-id=<id> --challenge "<56 characters>" --minutes 30 --scope kiosk --scope wifi
  ```

The offline enrolment record uses `fleetId`, `deviceId`, `ticketSha256`
(lowercase hex), `challenge` (32 bytes in unpadded base64url),
`attestationChain` (a leaf-first array of unpadded base64url DER certificates),
`facts` (including integer `sdk` and `firmwareFamily`, and
`enrollmentSpecificId` when used for binding), and `transcriptSignature`
(unpadded base64url DER ECDSA). The transcript is the canonical JSON array
`["dg-enrol/1", challenge, ticketSha256, chainSha256, factsSha256]`.
The last two values are lowercase hex SHA-256 digests of the canonical JSON
chain array and facts object. An enrolment ticket hashes the decoded 24 random
bytes. A bench code hashes its 16 ASCII characters. Both use the same
`ticketSha256` field. See [the v1 encoding contract](../docs/remote-contract/README.md).

Provisioning remains local by default. To build remote QR payloads supply
`--remote-server`, `--remote-root`, `--remote-fleet` and the name of the
environment variable that holds the ticket via `--enrolment-ticket-env`.
Repeat `--remote-tls-pin` for up to two pins. The bundle encodes the pins in
one comma-separated string. For a batch, set the path of `tickets.txt` in
the named `--enrolment-tickets-file-env` variable and use a new output
directory. The output files are private and the report maps them to their
ticket lines. The QR images carry the same credentials as the payload files.
