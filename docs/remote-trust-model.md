# Remote management trust model: a one-page summary

This is a short summary. The full design is
[ADR 43](remote-v1-adr.md) and [the design](remote-management.md). Threats and
privacy are in [remote-v1-security.md](remote-v1-security.md).

## Who can make a tablet do what

| Holder | Key or credential | Can | Cannot |
| --- | --- | --- | --- |
| Owner, offline | Fleet root key (USB drive, never on the server or Mac) | Sign key sets: which policy keys, server key and server URL a fleet trusts | Nothing day to day. Used only for rotation |
| Owner, offline | Fleet policy key (USB drive) | Sign a complete fleet policy for listed devices (`tools/fleet_admin.py policy`) | Sign commands |
| Relay server | Server key (OCI Vault after 9a) | Sign `lock_now` and `reapply`, each bound to one device, one sync nonce and an increasing sequence | Change any policy, read anything the device did not report, or reopen ADB |
| MCP on the owner's Mac | Scoped token in the Keychain (`read` or `command`) | Read status, audit and policy. Prepare a command and then confirm it (a person approves `confirm`) | Push or edit policy. No scope can |
| Each tablet | P-256 key generated in Android Keystore, attested | Sign its sync requests and reports | Speak for another tablet |
| Release pipeline | APK signing key, update-metadata key ([secure-updates.md](secure-updates.md)) | Ship signed app updates | Sign policy or commands. These keys stay separate from the remote keys |

## What the tablet checks

- **Signatures.** Every document is ECDSA P-256 (`SHA256withECDSA`), the same
  primitive the update channel uses, but with its own keys. An unsigned or
  wrongly signed document is refused. There is no "trust on first use"
  after enrolment.
- **Targeting.** A policy must list this device and this fleet. A command
  must name this device.
- **Freshness.** Policy versions only go up, and the journal guard keeps
  the floors. A command must answer the single outstanding sync nonce
  within 120 seconds in the same boot and carry a sequence above the
  stored floor. A replayed or delayed command is dropped.
- **Read-back.** A policy counts as applied only after Android reports the
  restrictions back (`verifiedGeneration` in the next report).

## Outbound only

The tablet starts every exchange (`POST /v1/sync`, about every 15 minutes, on
boot and after changes). It needs no inbound port, so school Wi-Fi, cellular
and NAT all work. A silent server changes nothing: the committed policy
stays in force.

## Local protections that do not depend on the server

- **Student kiosk floor.** While the kiosk is contained (active or faulted),
  factory reset from Settings and Safe Boot are forced on, whatever the
  stored choice. No maintenance window can relax them
  (`StudentKioskHardening`).
- **Factory reset protection.** The owner's Google account IDs arrive in the
  QR payload (`--frp-account`). They are applied only after an administrator
  confirms that exact list in the console, or sets a list there. They are then
  written with `setFactoryResetProtectionPolicy` and read back. A reset from
  recovery mode then leaves a tablet that will not finish setup without the
  owner's account. The IDs are not secrets.
  - A device moved to remote management keeps its FRP unchanged.
  - Over ADB, `frp-status`, `frp-confirm` and `frp-set` on the PIN-guarded shell bridge do the same.
- **Debugging.** ADB stays available until the signed self-update drill
  passes on the firmware family (design blocker 7). The kiosk flag
  `ADB_LOCK_AFTER_DRILL` is `false` and pinned by a test. Even after it is
  turned on, the PIN-gated, time-boxed and audited maintenance window
  remains the only way to reopen debugging.

## Changing a policy without the tablet UI (owner workflow)

On the offline signing machine, with the policy key on the owner's drive:

1. Write the policy body JSON (schema: [`v1.schema.json`](remote-contract/v1.schema.json)).
2. Run `python3 tools/fleet_admin.py policy --private-key <drive>/fleet-policy.pem --key-passphrase-env <VAR> --fleet-id <fleet> --keyset keyset.json --root-public-key root.pub.pem --key-set-version <n> --version <next> --body body.json --device-id <id> --enrolment-record <record.json> --inventory <inventory.json> --attestation-roots <roots> --revocation-list <status> --expected-package <app id> --expected-signer-sha256 <sha256> --previous previous.json --output policy-<next>.json`.
   The tool validates the body, shows a diff against `--previous`, and
   refuses ADB-off for a firmware family without a recorded self-update drill.
3. Upload the exact envelope to `POST /v1/admin/documents/fleet-policy` over
   the tailnet.
4. Check MCP `policy_get` and `device_status` for the new version and a
   matching `verifiedGeneration`.

The server and MCP never create or edit a policy. The deployment runbook is in
the server repository: `docs/deploy-oracle.md`.

## Secrets

None in the repository or in plain files on the tablet:
- The device key is non-exportable in Keystore.
- The server's credentials are systemd-encrypted, and later its key moves to
  OCI Vault.
- The MCP token is in the macOS Keychain.
- The offline keys stay on the owner's drive with a passphrase read from an
  environment variable.
