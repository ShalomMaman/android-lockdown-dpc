# Architecture overview

One page for a second maintainer. It says where things live and how they
connect; the linked design documents say why. Operational procedures are in
[RUNBOOK.md](RUNBOOK.md). Code paths below are relative to
`app/src/main/java/com/example/lockdowndpc/`.

Maakeh is a single Android app that runs as **Device Owner** (fully managed
device, `minSdk 26`, `targetSdk 36`). It has no server in its normal build:
policy is set on the device through a PIN-protected console, and updates come
from a signed metadata file. The pilot deployment is school tablets locked into
a two-site student kiosk (`KioskMode.MULTI_SITE`).

## Modules

| Package | Role | Key classes |
| --- | --- | --- |
| `admin/` | Device Owner entry points: the admin receiver, Android 12+ setup-wizard handlers, and a `DeviceAdminService` that keeps a package-change receiver alive. | `LockdownAdminReceiver`, `ProvisioningModeActivity`, `PolicyComplianceActivity`, `LockdownDeviceAdminService` |
| `policy/` | The policy engine, and by far the largest package. It stores what the administrator chose, applies it through `DevicePolicyManager`, and reads it back. Its areas are system restrictions, the app allow/block list, link-handler containment, the home filter, night and work hours, Play Store compatibility, the audit log and the management mode. | `LockdownPolicyController`, `PolicyReconciliationCoordinator`, `AdminAuthority`, `AuthorizedPolicyWriter`, `ManagementModeStore`, `SystemPolicyEnforcer`, `AllowedAppsStore`, `AuditLog`, `ReconciliationRecord` |
| `kiosk/` | Lock-task profiles: `OFF`, `SINGLE_APP`, `SINGLE_SITE` and `MULTI_SITE`. The rules are pure Java (state machine, validator, URL and origin guard). One controller does the Android work and one activity is the kiosk HOME. | `KioskController`, `KioskHostActivity`, `KioskStateMachine`, `KioskConfigValidator`, `KioskNavigationGuard`, `KioskOrigin`, `KioskConfigStore` |
| `security/` | The local administrator credential: a Keystore-HMAC'd PIN, progressive lockout, a single-use recovery code, the in-memory 3-minute session, and an adb-only PIN bridge. | `AdminPinStore`, `PinLockoutPolicy`, `AdminSession`, `ShellPinProvider`, `DurablePreferences` |
| `updates/` | Signed self-update. A periodic job fetches `latest.json` and verifies the ECDSA envelope, replay floor, hash and APK signer. It then installs silently through `PackageInstaller`. Builds without a channel have it disabled and fail closed. | `SecureUpdateManager`, `UpdateEnvelopeVerifier`, `UpdateStateStore`, `UpdateScheduler` |
| `remote/` | Remote management v1 (Kotlin): verifier, durable journal, sync engine, `lock_now`/`reapply` commands, re-anchor. **Build gate**: `REMOTE_ENROLMENT_ENABLED` is true in `release` and `remoteTest` (PR 9) and false in `debug`, which compiles the local transport stub. | `RemoteEngine`, `RemoteVerifier`, `RemoteJournal`, `RemoteJournalGuard`; glue in `policy/RemotePolicyRuntime.kt` |
| `health/` | A local health report: one Android reader feeding pure assess and redact steps. Anything it cannot prove is reported as *unverified*, never as healthy. | `DeviceHealthCollector`, `DeviceHealthAssessor`, `DeviceHealthReport`, `DeviceHealthRedaction` |
| `maintenance/` | Timed, audited relaxation windows of at most 4 h (app store, APK install, settings, USB, ADB break-glass). A window closes on expiry, reboot or a suspicious clock. | `MaintenanceCoordinator`, `MaintenanceStateMachine`, `MaintenanceGuard` |
| `ui/` | Compose console screens. Every screen except `MainActivity` is unexported and refuses to draw without a live admin session. | `MainActivity`, `SystemPolicyActivity`, `AllowedAppsActivity`, `MaintenanceActivity`, `DeviceHealthActivity` |
| `receivers/` | Re-applies policy after boot, after a package replace and after a clock, time-zone or exact-alarm change. Also receives the Android 14+ async policy results. | `PolicyRefreshReceiver`, `PolicyUpdateAuditReceiver` |

## Data flow: policy, apply, verify

```mermaid
flowchart LR
  subgraph Define
    C[Console screen<br/>PIN session] -->|AdminAuthority| W[AuthorizedPolicyWriter]
    W --> P[(SharedPreferences<br/>lockdown_policy, kiosk_policy, ...)]
  end
  subgraph Apply["Apply (single policy thread)"]
    T1[Console action] --> Q[PolicyReconciliationCoordinator]
    T2[Boot / package replaced / time change] --> Q
    T3[Package added or removed] --> Q
    Q --> A[LockdownPolicyController.apply]
    A --> D[DevicePolicyManager]
    A --> K[KioskController.reconcile]
    K --> D
  end
  subgraph Verify
    D -->|read back| R[ReconciliationRecord<br/>VERIFIED / FAILED]
    R --> H[DeviceHealthAssessor]
    P --> H
  end
  P --> A
```

1. **Define.** Every write from an administrator goes through
   `AuthorizedPolicyWriter`. The writer checks an `AdminAuthority` again at the
   moment of the write. The local authority exists only in `LOCAL_PIN`
   management mode and only with a live `AdminSession`.
2. **Apply.** All `DevicePolicyManager` work is serialized on one thread by
   `PolicyReconciliationCoordinator`, and nothing else calls `apply`.
   `LockdownPolicyController.apply` runs these steps in order: system policy,
   Play Store compatibility, the schedule, then `KioskController.reconcile`
   (lock-task allowlist, kiosk HOME, lock-task features), escape-surface
   hiding, link handlers, and package hiding. While protection is paused, the
   coordinator skips the pass and reports it as not verified.
3. **Verify.** A control counts as applied only after the platform reads it
   back. Each pass writes a `ReconciliationRecord` (outcome, time, trigger,
   detail). The health report re-reads every store. Proof older than 7 days
   makes the report *unverified*.

**Kiosk entry.** `KioskController.requestConfigure` stores a validated profile
and moves the kiosk to `ARMED`. `requestEnter` moves it to `ACTIVE`, then
allowlists only this package for lock task and makes `KioskHostActivity` the
persistent HOME. The **host** calls `startLockTask()` when it renders as HOME.
In `MULTI_SITE`, the host shows a tile per site in one hardened WebView.
`KioskNavigationGuard.evaluateAny` refuses every navigation outside the
configured origins (exact scheme, host and port; HTTPS only; escape schemes
blocked). After a reboot the host restores `ACTIVE` without a PIN, but only from
a persisted `ACTIVE`. The way out is 7 taps in the top start corner, then the
PIN. See [kiosk-mode.md](kiosk-mode.md).

The emulator smoke suite in `app/src/androidTest` drives exactly this path:
configure, enter, host in lock task, and a foreign origin refused. It runs on
API 26, 30, 34 and 37 in `.github/workflows/device-matrix.yml`.

## Trust model

Keys are deliberately separate. Losing one does not grant the power of another.

| Credential | Held by | What it authorizes | Rotation / loss |
| --- | --- | --- | --- |
| **APK signing key** | Owner (pilot keystore). The pilot signer is pinned in `updates/pilot/channel.json` (`apkSignerSha256`). | App identity. Android refuses any update from a different signer. The QR enrolment checksum is derived from it. | Only through an APK signing lineage, on Android 9 and later. Without the key, a reinstall needs a factory reset. [secure-updates.md](secure-updates.md#bootstrap-and-rollback) |
| **Update metadata key** (EC P-256, offline) | Owner. The public half is compiled in as `BuildConfig.UPDATE_PUBLIC_KEY`. | `latest.json`: version, URL, size, SHA-256 and expiry (91 days at most). | A release signed with the *old* key must ship the new public key. No procedure exists yet; see the runbook. [secure-updates.md](secure-updates.md#trust-boundary) |
| **Remote keys**: fleet root, fleet policy, server, device | Remote v1, **not active** in release builds | The root signs key sets. The policy key signs fleet policy. The server key signs only `lock_now` and `reapply`. The device key signs reports. | [remote-management.md §3](remote-management.md#3-architecture-and-keys), [remote-v1-runbooks.md](remote-v1-runbooks.md#revoke-access-or-a-key) |
| **Admin PIN + recovery code** | The school administrator | A local `AdminSession` (3 min) for console changes and kiosk exit. The recovery code opens one PIN reset. | Lockout is progressive. Without the PIN and the recovery code, the only route is re-enrolment. [RUNBOOK.md](RUNBOOK.md) |

The update key and the remote keys never sign each other's documents. The
remote design keeps the release key and the update key "separate and
unchanged". The pilot's management path today is wireless adb plus the
on-device console. Remote management is designed and tested but switched off.

## Decisions and design documents

- [ADR 43 — Remote management v1](remote-v1-adr.md): the only formal ADR (decision, alternatives considered).
- [Remote management design](remote-management.md): keys, management modes, the journal, the recovery code and the threat model. Also [remote-v1-security.md](remote-v1-security.md) and [remote-v1-runbooks.md](remote-v1-runbooks.md).
- [Secure updates](secure-updates.md), [update drill](update-drill.md), [pilot release automation](pilot-release-automation.md), [production release](production-release.md), [update hardening proposals](security-hardening/remote-updates/).
- [Kiosk mode](kiosk-mode.md), [package reconciliation](package-reconciliation.md), [night and work hours](night-and-work-hours.md), [Play Store compatibility](play-store-compatibility.md), [production roadmap](production-roadmap.md) (maintenance mode).
- [Provisioning](provisioning.md), [hardware validation](hardware-validation.md), [device matrix](device-matrix.md) (real-device evidence), [complexity audit 2026-11](audit-2026-11.md).

## Build variants

| Variant | Purpose |
| --- | --- |
| `debug` | Development and emulator CI. `testOnly`, debuggable. |
| `release` | Pilot APK. Minified, with no update channel unless built with `gradle/pilot-update.init.gradle.kts`. CI checks the remote gate is off. |
| `remoteTest` | Bench-only remote enrolment. Separate app ID (`.remotetest`) and throwaway signer. |

CI: `android-ci.yml` runs unit and Robolectric tests, lint and the release
hardening checks. `device-matrix.yml` runs the emulator matrix on PRs that touch
`app/**`, and nightly. `publish-pilot-release.yml` signs and publishes pilot
releases.
