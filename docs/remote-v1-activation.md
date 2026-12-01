# Remote management v1 — activation tracker (PR 9)

This page tracks what stands between the merged remote-management code and
PR 9, the gate PR that turns `REMOTE_ENROLMENT_ENABLED` on in release builds.
It changes no rule from the [ADR](remote-v1-adr.md) or the
[design](remote-management.md):

- fleet policies are signed **offline** by the owner's fleet policy key;
- the server only relays signed documents and can send only `lock_now` and
  `reapply`, signed with its own server key;
- the update-channel key stays separate from every remote key.

Status as of 2026-12-01. The gate is **off**, and it stays off until the owner
explicitly approves activation.

## 1. What PRs 1–8 already merged

| Design PR | Content | Merged as |
| --- | --- | --- |
| 1 | Design and accepted ADR, threat model, runbooks | #82, #106 |
| 2 | Stable audit event codes; the health export carries them | #89 |
| 3 | Management-mode boundary, `AdminAuthority` / `AuthorizedPolicyWriter`, gate off | #95 |
| 4 | Shared contract and vectors | #96 |
| 5 | Verifier, journal, projection, recovery engine (no network) | #97, #99, #100, #101, #102 |
| 6 | Provisioning activities, remote baseline, shared enrolment gate | #83 |
| 7 | `fleet_admin.py` (keys, tickets, A7 inventory, policy, recovery, re-anchor) and remote QR options | #103, #104 |
| 8 | Remote-test artifact and device client; transport compiled out of release | #105, #108, #109 |
| 9c | Console parity registry, student kiosk reset floor, owner FRP accounts | #135 |
| Server | Test server (design PR 8), scoped credentials, prepare/confirm commands, stdio MCP (9b), he/en messages | private repo, PRs 1–3 |

## 2. Remaining blockers and the plan for each

Numbers 1–9 are the blockers in [section 13](remote-management.md#13-blockers-and-open-questions).
Numbers 10 and 11 were found in this audit.

| # | Blocker | State | Plan | Who |
| --- | --- | --- | --- | --- |
| 1 | Hardware evidence for enrolment, cancel, server-down, interrupted apply, reboot before first unlock | Drill written | Run [Group R](hardware-validation.md#group-r--remote-v1-activation-drill-galaxy-tab-a11-sm-x230) R-1 to R-6 on a lab SM-X230 | Owner with a witness |
| 2 | Enrolment identity on real hardware (attestation, locked bootloader, A7 inventory match) | Client and offline checks merged | Group R R-1 steps 4–5 | Owner |
| 3 | Final production application ID and signer | #138 open (`il.co.shalommaman.deviceguard`) | Merge #138. The owner decides whether the pilot signer becomes the production signer (`apksigner rotate` with a lineage can change it later) | Owner, #138 session |
| 4 | Verifiable audit export matched to signed device read-back | Hash-chained audit exists in the server | Server PR: `export-audit` / `verify-audit` with checkpoints. Copy checkpoints off the Mac (see section 4) | Server PR, then owner |
| 5 | Hosting approval; production relay, scoped access, server-key protection, relay recovery | **Hosting approved 2026-12-01** (section 4). The server PR adds the Mac mini kit; it is not deployed yet | Mac mini + Tailscale Funnel (free). The device API is public; the admin API and MCP are tailnet-only. The server key lives in the macOS Keychain instead of a KMS/HSM. Still to do: deploy, then run the restore and key-down drills | Mac session or owner runs the steps |
| 6 | Fleet policy key custody | Not decided | Recommendation in section 4 | Owner decides |
| 7 | Signed self-update drill before anything disables ADB | 0.6.1 self-updated in the field on 2026-12-01 | The remote baseline keeps ADB on (`RemoteProvisioning.baseline()` uses the pilot defaults), so activation does not depend on it. Run Group R R-8 before any fleet policy sets `developer_options_and_adb: false` | Owner |
| 8 | A1–A7 on the activation candidate, plus an independent review | Pending | After 1–7 and 10–11: rerun the A1–A7 regression tests on the candidate and ask for a review of this tracker and the PR 9 diff | Reviewer |
| 9 | Consent, revocation, view-only phase, runbook rehearsal, owner-facing recovery flow | **Recovery code entry implemented** (this PR). Other items pending | Group R R-7 rehearses the one-use code. Start the pilot read-only (MCP read tools), then the app allow/block pilot, then commands after a separate approval | Owner |
| 10 | **Remote kiosk.** A fleet policy carries the kiosk, and `kiosk-off` is its local way out | **Implemented** (remote-kiosk PR) | See section 3. Hardware evidence is Group R R-4; do not enrol school tablets in remote mode until R-4 has passed on the lab SM-X230 | Owner runs R-4 |
| 11 | Release transport | **Seam implemented** (this PR) | `remoteEnrolmentInRelease` in `app/build.gradle.kts` selects both the compiled gate and the transport source set, so activation cannot ship the flag without the transport, or the transport without the flag | Done |

## 3. Remote kiosk (blocker 10)

The school tablets exist to run the two-site kiosk. **Status: implemented in
the remote-kiosk PR**; what is left is the hardware check R-4. Before it, a
fleet policy could not set a kiosk: `RemotePolicyProjection` refused any
`kiosk.mode` other than `OFF`, because a kiosk needs a local way out. The
remote-kiosk PR adds, as planned:

1. **A third recovery override, `kiosk-off`.** It goes into the fixed override
   enumeration, the schema, the vectors (reviewed by a second agent before any
   code uses them, as for PR 4), the generation hash, `fleet_admin.py`, and the
   server's report parsing. It clears when a newer fleet policy commits, like
   the other two.
2. **A projection** of `kiosk` through `KioskController` with the
   `CommittedPolicy` authority. The site list is validated by the existing
   `KioskConfigValidator`.
3. **Read-back** in the strict remote pass (lock task packages, features, HOME
   resolution) through `KioskReadback`. Boot restore must work in remote mode
   too.
4. **The kiosk admin gesture** opens the remote console's emergency recovery
   entry in remote mode. It opens the PIN screen only in local mode.
5. **The student kiosk floor** (`StudentKioskHardening`) applies in a remote
   pass the same way it does locally.
6. **Group R R-4** changes from a refusal check to the full kiosk check.

Decisions made in that PR:

- A fleet kiosk has the shape of `localPolicy.kiosk`, `locked` included. A
  kiosk profile is entered unless the policy says `locked: false`, which only
  arms it. `dg.py fleet-body` keeps `locked`.
- The kiosk is validated by the same code as the local document
  (`LocalPolicyDocument.kioskPlan`), so a kiosk the console would refuse is
  refused before commit with `doc-field-invalid` at `/policy/kiosk`.
- A remote pass enters a committed kiosk before its other steps and brings the
  kiosk host forward. It leaves a kiosk without waiting for the network
  read-back, so `kiosk-off` works while the filter cannot be verified.
- **A kiosk needs a held recovery verifier.** A kiosk policy is refused before
  commit with `remote-kiosk-needs-recovery` (at `/policy/kiosk`) while the
  device holds no verifier: none was staged yet, or the last code was used.
  The previous generation stays the target. Documents in one sync are
  processed policy first, so when a fresh verifier arrives with the policy,
  the policy is refused once and committed on the next sync. `fleet_admin.py
  policy` warns on every kiosk policy.
- **A remote kiosk holds the device only while kiosk-off can run**: the build
  gate is on, the journal has no failure and has converged after any
  re-anchor, and a verifier is held. Otherwise boot restore does not enter
  it, the remote pass releases lock task, HOME and the host
  (`remote-kiosk-recovery-unavailable`), and the host shows "Managed policy
  unavailable" without lock task. So using the code for `network-off` alone
  also releases the kiosk until the owner sends a fresh verifier. This is
  deliberate: a kiosk without a working way out is worse than no kiosk.
- A committed single-app target that is removed later is still projected;
  the host's FAULT state and the read-back report it. Only a new policy
  naming a missing target is refused.
- Still open outside this repository: the server's report parsing must accept
  `kiosk-off` in the `overrides` list (private server repository).

This is a contract change, so it gets its own design note and review. It does
not change who can sign: a kiosk still comes only from an offline-signed fleet
policy.

### Fleet filter (PR5, device half)

A fleet policy now carries the light family filter (`filter`, the `localFilter`
shape) and `profile`. **Owner decision:** `profile: light` is refused before
commit with `remote-light-unsupported`. LIGHT stops hiding apps, and the strict
remote pass does not yet verify that hiding change with the rigour of the local
LIGHT pass; a fleet policy carries `profile: standard`. Allowing LIGHT remotely
needs its own design note and remote pass tests. `network-off` now turns the
family filter off together with the home filter.

## 4. Hosting, keys and audit (free, no cloud bills)

- **Relay host.** The owner's always-on Mac mini, next to the home filter.
  Tailscale Funnel publishes only the device paths over public HTTPS. The admin
  API and the MCP server listen on a separate loopback port that is published
  only inside the tailnet. The exact Mac steps, launchd files, backups and
  rollback are in the private repository's `docs/hosting-mac-mini.md`. Never
  copy the Funnel host name or any Tailscale address into this public
  repository.
- **Decision, 2026-12-01.** The owner approved hosting the relay on the Mac
  mini over Tailscale Funnel, with the server key and admin token in the macOS
  Keychain instead of a KMS/HSM. The owner accepts this residual risk: code
  running as the relay's user on the Mac can read the Keychain item and issue
  `lock_now` and `reapply` to enrolled devices. It cannot sign or change
  policies, cannot touch the fleet root or the update key, and is bounded by
  the device-side `commands-off` override. The upgrade path is a Secure Enclave
  signing helper.
- **TLS.** Funnel serves Let's Encrypt certificates that rotate. Leave
  `dg.remote.tls` empty, or pin both ISRG roots. The device authenticates every
  policy and command by signature (`RemoteVerifier`), not by TLS.
- **Server (command) key.** It is held in the macOS Keychain and read into
  memory by the relay. This is weaker than a KMS/HSM: anyone with code
  execution as the relay user on the Mac can use it. By design, that exposure
  is limited to `lock_now` and `reapply`. The device-side `commands-off`
  recovery override and the [server-compromise runbook](remote-v1-runbooks.md#server-compromise)
  bound it. A later step is a Secure Enclave signing helper.
- **Fleet root and fleet policy keys** (recommendation for blocker 6). Keep
  them as passphrase-encrypted PEM files on the owner's Windows laptop, outside
  every checkout, with a second encrypted copy on an offline USB stick. Keep
  each passphrase in Windows Credential Manager, and in the owner's password
  manager as a backup. `fleet_admin.py` reads the passphrase from an
  environment variable (`--key-passphrase-env`) that is set from Credential
  Manager only for that one command. Only the owner signs. These keys never go
  to the Mac, the relay, GitHub or MCP. Run `fleet_admin.py` under WSL (or any
  POSIX Python): it writes owner-only files with `os.fchmod`, which Windows
  Python lacks, and its tests fail there for that reason.
- **Update key.** It is unchanged and separate. Nothing here reads or moves it.
- **Audit.** The relay's hash chain is exported every night. Checkpoints are
  copied to storage the relay does not administer (the owner's laptop or a
  personal cloud drive). `verify-audit` checks continuity offline. Device
  read-back is checked against the signed reports, as
  [security section "Data and audit"](remote-v1-security.md#data-and-audit)
  requires.

## 5. QR enrolment and the #138 identity reset

#138 changes the application ID, so every tablet will be re-enrolled from a QR
code anyway. Moving a device from local to remote mode also needs a factory
reset, because bench enrolment refuses a device with local state.

- **Recommended now:** re-enrol the class with #138's local whole-class QR (the
  kiosk stays locally managed, over ADB). Enrol the lab tablet with a remote QR
  (Group R R-0 step 6) to collect the evidence.
- **After remote kiosk and activation:** move the class to remote mode in one
  more QR reset. A remote QR is built with the same `provisioning_payload.py`
  and cannot carry `--kiosk-policy`: the kiosk comes with the first signed
  fleet policy instead.
- A single reset straight to remote mode is possible only if the class waits
  for blockers 1–11, R-4 included.

## 6. The activation diff (do not merge without the owner's explicit OK)

PR 9 changes exactly these, and nothing else in the gate path:

1. `app/build.gradle.kts`: `val remoteEnrolmentInRelease = true`.
2. `app/build.gradle.kts`: `verify<Variant>RemoteEnrolmentGate` expects
   `true` for the release variant.
3. `tools/verify_release_apk.py`: the compiled gate check expects `"true"`
   (and its tests).
4. `RemoteDeviceClientTest`, `ModeBoundaryTest`, `RemotePolicyGatewayFaultTest`
   and `LocalRemoteTransportStubTest`: switch the release expectations. The
   last one runs only for debug after the flip.
5. Release notes, plus the device matrix rows for Group R on the candidate.
