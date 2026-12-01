# ADR 44 — Local release fallback

**Status: Accepted (2026-12-01), implemented** as `tools/release_local.py`,
`tools/release-local.ps1` and `tools/release-local.sh`. See
[release-local.md](../release-local.md).

**Implementation note.** Both keys use the generic-credential store: Windows
Credential Manager (DPAPI) or the macOS Keychain. The APK key does not use the
Windows certificate store, because Gradle's signing config reads a keystore
file. For one run only, the tool writes the keys to a private temp folder and
destroys it in a `finally` block, as the workflow does on its ephemeral runner.
`publish_update.py` is unchanged.

## Context

Today a pilot release can only be made by the `Publish Pilot Release`
workflow ([pilot-release-automation.md](../pilot-release-automation.md)). Two
private keys live only as GitHub **environment secrets** in `pilot-release`:

- the **APK signing key**, which is the app's identity;
- the **update-metadata key**, an EC P-256 key that signs `latest.json`.

The workflow decodes both into an ephemeral runner, builds, verifies, runs the
offline update drill, publishes a draft release, and opens the metadata PR.

When GitHub Actions is unavailable, for example through an outage or a billing
block, no release can be made at all. That includes an urgent corrective
release. The [runbook](../RUNBOOK.md#4-roll-back-a-bad-release) depends on
rolling forward quickly, because a downgrade is impossible.

## Decision (proposed)

Add a **local release fallback**. It builds, signs and publishes the same pilot
release and signed metadata from the owner's own machine, with the same gates
as the workflow. It is used only when Actions is unavailable. Its rules:

1. **Keys live only in the OS keystore and never in files.**
   - Windows: the user certificate store (`Windows-MY`, a CNG key marked
     non-exportable) for the APK key, and Credential Manager (protected with
     DPAPI) for the metadata key.
   - macOS: the login or a dedicated Keychain.
   - The tool reads a key into process memory only. It never writes a
     keystore, a PEM or a passphrase to disk, to logs or to shell history.
2. **The same gates as CI, run locally, in the same order.** The tool
   refuses to run unless:
   - the tree is clean and `HEAD` equals `origin/main`;
   - `tools/check` passes;
   - the version is higher than the signed `latest.json`;
   - the exact-signer and channel checks pass (`verify_pilot_apk.py`);
   - the envelope verifies independently;
   - the offline update drill against the currently published APK passes.
3. **The same publication order.** First a draft release with the APK,
   envelope and drill record. Then the metadata PR. Then the release is
   published. The metadata merges last, by the owner's admin-merge with
   `local-verified` green ([ci.md](../ci.md#the-required-check-local-verified)).
4. **The update-channel key stays separate from the APK key.** It has its own
   keystore entry and its own unlock prompt, and it is never derived from or
   wrapped by the APK key. Signing the APK and signing the envelope are
   separate steps. The channel key can be moved to a hardware token (option C)
   without touching the APK key.
5. **Provenance is recorded.** The release notes say "built locally on <machine>
   because Actions was unavailable". The record includes the tool version,
   the SHA, and the drill record that is already attached.

## Key-custody options

| Option | APK signing key | Metadata key | Pros | Cons |
| --- | --- | --- | --- | --- |
| **A. Status quo: GitHub environment secrets only** | Env secret (Base64 keystore) | Env secret (encrypted PEM + passphrase) | No key on any laptop; protected-branch gate; ephemeral runner; one-click releases | No release without Actions; GitHub (and anyone who can edit the workflow on `main`) is in the trust path |
| **B. GitHub secrets + OS keystore copy (this ADR)** | GitHub secret, plus a non-exportable copy in `Windows-MY` or the Keychain | GitHub secret, plus a Credential Manager or Keychain entry | Releases still possible during an outage; keys never in files; same gates | Two copies widen exposure; malware on the unlocked laptop can *use* (not export) a key; local builds are less isolated than an ephemeral runner |
| **C. Hardware token for the metadata key** | As in B | YubiKey PIV (P-256) or another PKCS#11 token; signs on the device | The metadata key cannot be copied; each signature needs touch or a PIN | Device cost; the tools need PKCS#11 support; a lost token means rotating the metadata key, which has no rehearsed procedure yet |
| **D. Offline signing machine** | Air-gapped machine | Air-gapped machine | Strongest isolation | Slow and manual; unrealistic for a single owner who needs an urgent fix |

**Recommendation.** Option **B** now, keeping the GitHub secrets as the normal
path. Option **C** for the metadata key later, when the tools support PKCS#11.

## Practical notes for an implementation (not part of this decision)

- `apksigner` can sign from the Windows store with
  `--ks NONE --ks-type Windows-MY` (SunMSCAPI) and from the macOS Keychain with
  `--ks-type KeychainStore`. Both can use a non-exportable key.
- A Credential Manager generic credential holds at most 2,560 bytes. That is
  enough for an encrypted P-256 PEM, but not for a typical PKCS#12 keystore,
  which is one reason the APK key belongs in the certificate store.
- `tools/publish_update.py` currently takes `--private-key <file>`. It would
  need a stdin or file-descriptor input so the PEM never touches disk. That is
  a change to `tools/`, and it is out of scope until this ADR is accepted.
- Importing the existing pilot keys into the OS keystore is a one-time step
  for the owner. It must happen on the owner's machine, never in a session
  transcript.

## Risks

- **A compromised laptop.** While the keystore is unlocked, malware could ask
  for signatures. Mitigations: non-exportable keys; a per-use prompt (Windows
  "strong key protection", a macOS Keychain ACL that asks on every use); a
  hardware token for the metadata key.
- **A build from the wrong source.** The tool's own checks (clean tree,
  `HEAD == origin/main`) are the only guard; no protected-branch rule enforces
  them.
- **Drift from CI.** If the local tool and the workflow diverge, one path
  could skip a gate. Both should call the same scripts, and a test should
  assert that they run the same steps.
- **Rollback is impossible either way.** A bad local release is fixed only by
  a higher `versionCode`, exactly like a CI release.

## Consequences

Accepting this ADR means:

- a `tools/release_local.*` implementation and the `publish_update.py`
  input change described above;
- a runbook section and a rehearsal on a bench tablet;
- an entry in the [ADR index](README.md).

Rejecting it keeps option A. Releases then wait for Actions to recover.
