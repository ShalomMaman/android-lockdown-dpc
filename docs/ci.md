# CI and local verification

## Workflows

| Workflow | Runs on | What it does |
| --- | --- | --- |
| `Android CI` (`android-ci.yml`) | Every PR to `main`, every push to `main`, and dispatch | Parallel jobs: `unit-tests` (unit and Robolectric tests, one job per variant, plus the publisher tests in `tools/`), `lint` (release variant only), `release-checks` (release hardening and remote-test isolation) and `pilot-channel` (the APK built with the explicit pilot update channel). The aggregate job **`verify`** is the only required check. |
| `Device matrix` (`device-matrix.yml`) | PRs that touch `app/**`, and nightly | The instrumented smoke suite on emulators at API 26, 30, 34 and 37, with the app as device owner. |
| `CodeQL` (`codeql.yml`) | Actions and Python: every PR. Java/Kotlin: pushes to `main`, nightly and dispatch | Code scanning. It is not required. Dormant until the owner turns CodeQL *default setup* off and sets the repository variable `CODEQL_ADVANCED=true`; until then default setup keeps scanning every PR as today. |
| `Publish Pilot Release` | Manual dispatch on `main` | See [pilot-release-automation.md](pilot-release-automation.md). |

How `Android CI` behaves:

- **Docs-only PRs.** If a PR changes only Markdown, images under
  `docs/assets` or `docs/brand`, `LICENSE` or `NOTICE`, the Android jobs are
  skipped and `verify` passes. `docs/remote-*` is not docs-only, because the
  contract tests read it.
- **Cancelling.** A newer push to a PR cancels that PR's older run. Runs on
  `main`, and dispatched runs, are never cancelled.
- **Caches.** The Gradle build cache and configuration cache are on. A
  configuration-cache problem only produces a warning. Gradle caches are
  written from `main` and only read by PRs.

## One-command local check

`tools/check.sh` (macOS/Linux) and `tools/check.ps1` (Windows) run exactly the
tasks of `verify`, with the same hostile environment values and the same
caches. Run one before pushing.

```powershell
powershell -ExecutionPolicy Bypass -File tools\check.ps1
```

```bash
tools/check.sh
```

Opt-in pre-push hook: `tools/check.sh --install-hook` or
`tools\check.ps1 -InstallHook`. Skip it once with `git push --no-verify`.

On Windows, the script finds JDK 17 and the Android SDK when `JAVA_HOME` and
`ANDROID_HOME` are unset. It also provides the `python3` command that the
Gradle verification tasks call, through a private venv under
`.gradle\check-python`. It puts the newest SDK build-tools on `PATH` for the
APK verifiers.

Windows notes:

- **Line endings.** `.gitattributes` checks every source file out with LF,
  whatever `core.autocrlf` says. Some tests split sources on `"\n"`, so a
  CRLF checkout fails them. The script refuses a checkout that still has CRLF
  source files, which happens with a clone made before `.gitattributes`
  existed. On a clean tree, fix it once with
  `git rm -r --cached -q . ; git reset -q --hard`.
- **What Windows cannot run.** The `tools/` Python unit tests use POSIX file
  APIs (`os.fchmod`, `O_NOFOLLOW`) on purpose, so `check.ps1` skips them with a
  warning, and its `local-verified` description says so. CI, and
  `tools/check.sh` on macOS or Linux, run them.
- **Encoding and dexdump.** The script sets `PYTHONUTF8=1`, because Python
  otherwise decodes `aapt2` output with the ANSI code page, for example cp1255.
  The Windows `dexdump.exe` in build-tools 36 and 37 cannot read a DEX inside an
  APK. A shim in the private venv therefore extracts `classes*.dex` first. The
  verifiers themselves are unchanged.
- **Shared machine.** The script never runs `gradlew --stop`, because other
  sessions on the same machine use the same Gradle daemons. Do not add it.

## When GitHub Actions is unavailable: `local-verified`

Actions can be unavailable, for example because of an outage or a billing
block. The local check can then record an **honest, separate** commit status:

```powershell
powershell -ExecutionPolicy Bypass -File tools\check.ps1 -PublishStatus
```

```bash
tools/check.sh --publish-status
```

- The status context is `local-verified`. It is **never** `verify`, which only
  CI reports, and the required check stays `verify`.
- The script posts only when the working tree is clean, `HEAD` is already
  pushed to GitHub, and `HEAD` is unchanged at the end of the run. The status
  goes on that exact SHA, and its description names the machine, the duration
  and the SHA.
- **It is trust-based.** Anyone with write access and a `gh` login can post a
  status, and nothing proves which code the machine actually ran. That is
  acceptable only because this is a single-owner repository. It is evidence,
  not enforcement.

The fallback, for the owner only:

1. Confirm that Actions is really unavailable, not just slow.
2. On the PR's **exact head SHA**, `local-verified` must be green. A green
   status on an older SHA does not count.
3. The owner may then admin-merge. The PR records it, in a comment such as:
   `Admin-merged without CI: Actions unavailable (<reason>). local-verified
   green on <sha> (<machine>, <duration>).`
4. When Actions returns, re-run `Android CI` on `main` and fix anything it
   finds first.

Actions remains the safety net whenever it is available. Branch-protection
settings are not changed by this repository.

## Self-hosted runners

The repository uses GitHub-hosted runners only. The owner has a separate
self-hosted runner fleet, managed outside this repository, that a workflow
could target later. Before any job here moves to it, two conditions must hold
because the repository is public:

- Pull requests from forks never run on it. Jobs are limited to `push`,
  `workflow_dispatch`, and pull requests from this same repository.
- It gets an isolated or ephemeral work directory and no access to signing
  secrets.

## Related

- [ADR 44 (Proposed): local release fallback](adr/0044-local-release-fallback.md)
- [ADR index](adr/README.md)
