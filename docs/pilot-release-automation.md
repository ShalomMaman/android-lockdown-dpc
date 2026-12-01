# Protected pilot release automation

The `Publish Pilot Release` workflow turns one reviewed release commit on
`main` into a signed, verified pilot release. It replaces the previous sequence
of manual build, upload, envelope signing, verification, and metadata editing.

Publication remains an explicit product decision. Ordinary merges never ship a
new APK. The operator selects the current `main` commit and runs the workflow;
that dispatch is the single release approval.

## Security boundary

The workflow uses the GitHub environment named `pilot-release`. That environment
accepts only protected branches. Its secrets are not repository secrets and are
not available to ordinary CI, pull requests, or builds from unprotected refs.

Six environment secrets are required:

| Secret | Purpose |
| --- | --- |
| `PILOT_SIGNING_KEYSTORE_B64` | Base64 of the existing pilot APK keystore |
| `PILOT_SIGNING_STORE_PASSWORD` | Keystore password |
| `PILOT_SIGNING_KEY_ALIAS` | Alias of the enrolled pilot signing key |
| `PILOT_SIGNING_KEY_PASSWORD` | Private-key password |
| `PILOT_UPDATE_PRIVATE_KEY_B64` | Base64 of the encrypted P-256 metadata private key |
| `PILOT_UPDATE_KEY_PASSWORD` | Metadata-key passphrase |

The two private files are decoded only into the ephemeral GitHub-hosted runner,
mode `0600`, after the trusted-source check. They are deleted by an `always()`
cleanup step. Password values are passed only as masked environment secrets.
The repository contains only the public trust record in
`updates/pilot/channel.json` and `updates/pilot/public-key.pub`.

Do not generate replacement keys for this setup. Existing enrolled devices
accept only the current APK certificate and metadata key. The workflow verifies
both fingerprints before it can create a release.

## One-time setup

An administrator must populate the six environment secrets from the existing
vaulted pilot material. Encode each private file as one Base64 string outside
the repository. Do not paste a key, keystore, password, or encoded private file
into an Issue, Pull Request, workflow input, terminal transcript, or Actions
log.

The environment policy and secret names can be reviewed under:

`Repository settings → Environments → pilot-release`

The environment is intentionally restricted to protected branches. Adding a
required deployment reviewer is supported, but changes the operator experience
from one action (dispatch) to two actions (dispatch and deployment approval).

### Metadata Pull Request gate (since 2026-12-01)

The required check on `main` is now `local-verified` (see [ci.md](ci.md)). The
generated metadata commit changes only `updates/pilot/latest.json`, which the
workflow has just signed and verified against the exact APK. Instead of waiting
about 18 minutes for a full Android CI rebuild, the workflow runs a
metadata-only check:

- the commit is a direct child of the released `main` commit and changes only
  `updates/pilot/latest.json`;
- the committed file is byte-identical to the verified envelope;
- `tools/verify_pilot_apk.py` re-verifies the signature, the schema and the
  binding to the exact APK from the committed file;
- `tools/check_metadata_expiry.py --min-days 10` must pass (fail closed).

Only then does it post `local-verified` on that exact SHA, with the run linked.
This is the only workflow with `statuses: write`. The release is still published
before the metadata merges. Android CI still runs on the Pull Request as a
non-blocking backup.

### Release GitHub App for the metadata Pull Request

With `local-verified` required, the App is optional. A Pull Request opened with
`GITHUB_TOKEN` no longer stalls, because its pending `pull_request` CI run does
not block the merge. The App remains useful so that the backup CI run on the
Pull Request starts without manual approval. The history below explains why it
was added.

GitHub treats a Pull Request opened with the workflow's `GITHUB_TOKEN`
differently from other Pull Requests. Its `pull_request` Android CI run stops in
`action_required` until someone approves it by hand. The protected-branch rule
counts the `verify` check from that run, the newest one on the head commit, so
the green `workflow_dispatch` run on the same commit does not unblock the merge.
Every release then stalls at "pending channel activation".

The workflow therefore opens the metadata Pull Request as a dedicated GitHub
App. A Pull Request authored by an installed App runs CI normally, and its
`verify` check counts. The required check, the strict up-to-date rule and
Auto-merge stay exactly as they are; nothing is bypassed.

**Why an App and not a token.** A personal access token is long-lived and
tied to a person. Copied into a secret, it acts with that person's reach, and
it must be rotated by hand. An App's private key cannot act directly. Each run
mints its own installation token with `actions/create-github-app-token`
(MIT). That token is limited to this repository, carries only `contents: read`
and `pull-requests: write`, expires within an hour, and is revoked when the job
ends. The App cannot push to `main`, approve reviews, change settings or read
secrets. The workflow still pushes the metadata branch, and requests
Auto-merge, with `GITHUB_TOKEN`.

**Alternative considered.** The workflow could post the result of the
dispatched run as a `verify` check on the head commit. That would teach the
release job to write the very check that protects `main`, and it could still be
overtaken by the pending `pull_request` run. It was rejected.

One-time setup, by the repository owner:

1. Create a GitHub App under *Settings → Developer settings → GitHub Apps*, for
   example `maakeh-release-bot`. No webhook, no callback URL. Repository
   permissions: **Contents: Read-only** and **Pull requests: Read and write**.
   No other permissions, and no account permissions. Allow installation only on
   this account.
2. Install it on **only** `android-lockdown-dpc`.
3. Generate a private key. Store it as the **environment** secret
   `PILOT_RELEASE_APP_PRIVATE_KEY` in `pilot-release`, pasting the PEM straight
   into the secret field. Then delete the downloaded `.pem` file; GitHub keeps
   no copy and a new key can be generated at any time.
4. Store the App's *Client ID* as the **environment** variable
   `PILOT_RELEASE_APP_CLIENT_ID` in `pilot-release`. It is not a secret.

Both live in the `pilot-release` environment, so only the protected release
job on `main` can use them. To rotate, generate a new private key, replace the
secret, then delete the old key in the App settings. If the variable is unset,
the workflow falls back to `GITHUB_TOKEN` and prints a warning; the run then
needs the manual approval described above.

Repository Auto-merge must be enabled. The generated metadata Pull Request still
obeys the protected `main` rules and the required `local-verified` check; Auto-merge does
not bypass either control. It only lets GitHub complete the merge after those
controls report success.

## Prepare a release commit

1. Change `versionCode` and `versionName` once in `app/build.gradle.kts`.
   `versionCode` must be strictly higher than the signed value in
   `updates/pilot/latest.json`.
2. Update release-facing documentation and complete the normal reviewed Pull
   Request. Merge it to `main` only after Android CI is green.
3. Do not edit `updates/pilot/latest.json`. The protected workflow creates that
   signed file from the exact release APK.

The Gradle release gate reads the version directly from the Android
configuration, so the same version no longer needs to be copied into Gradle
verification tasks or CI commands.

## Publish

Open `Actions → Publish Pilot Release → Run workflow`, select `main`, optionally
enter release notes, and run it. The workflow then:

1. proves it is running the current protected `main` commit;
2. restores the two private files in the ephemeral runner;
3. checks the exact commit for a green `verify` check (Android CI) or a green
   `local-verified` status, waiting up to 15 minutes while `verify` is still
   running. If there is one, the tests and lint already ran on this commit,
   including legs compiled with the pilot channel, and are not repeated. In
   every other case it runs them itself. Emulator jobs never gate a release.
   It then runs the channel-aware release build, exact signer verification,
   and compiled-channel verification;
4. verifies the current signed envelope and requires a higher `versionCode`;
5. creates and independently verifies the new signed envelope;
6. downloads the current public APK, checks its signed hash and size, and runs
   the offline in-place update drill;
7. creates a draft prerelease containing the APK, envelope, and drill record;
8. opens a generated metadata Pull Request (as the release GitHub App when
   configured), runs the metadata-only check above on that commit, and posts
   the required `local-verified` status on it;
9. publishes the immutable GitHub Release;
10. only after the APK is public, requests protected Auto-merge for the verified
    metadata Pull Request and checks its state for up to 30 minutes;
11. if GitHub confirms the merge, reads `latest.json` back from public `main`
    and requires byte-for-byte equality with the verified envelope. If the Pull
    Request is still open with Auto-merge enabled, the run succeeds and reports
    that channel activation is pending.

The workflow never overwrites a tag, release, asset, output file, or metadata
branch. A release therefore has one identity and one auditable artifact set.

## Failure and recovery

The active update channel is changed only at the end. A build, signing,
verification, drill, draft-release, or metadata-CI failure leaves the existing
`latest.json` unchanged.

If a run stops after creating a draft release, inspect and delete that draft
before retrying the same version. If it stops after publishing the release but
before Auto-merge activates the metadata, the release is a safe orphan: inspect
the generated metadata Pull Request, confirm that `local-verified` on its head
links to the release run, and enable or complete its protected merge. Do not
recreate or overwrite the tag. The metadata-only check verifies the metadata
commit before release publication. If the run reports pending channel activation, inspect the
linked Pull Request for remaining requirements and check `latest.json` on
`main` after it merges.

If a bad build ever reaches a device, Android and the replay floor prevent a
downgrade. Fix it with a new, higher `versionCode` and roll forward.

This automation proves the offline release chain. The separate physical-device
self-update gate in [`update-drill.md`](update-drill.md) still must pass before
ADB is treated as an exceptional recovery path.
