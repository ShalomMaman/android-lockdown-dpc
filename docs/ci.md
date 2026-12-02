# CI and local verification

## Workflows

| Workflow | Runs on | What it does |
| --- | --- | --- |
| `Android CI` (`android-ci.yml`) | Every PR to `main`, every push to `main`, and dispatch | Parallel jobs: `unit-tests` (unit and Robolectric tests, one job per variant, plus the publisher tests in `tools/`), `lint` (release variant only), `release-checks` (two parallel legs: release hardening, and remote-test isolation) and `pilot-channel` (parallel legs, all built with the explicit pilot update channel: the APK checks, each unit-test variant, and lint). `Publish Pilot Release` reuses a green `verify` (or `local-verified`) on the released commit instead of repeating tests and lint, and runs them itself when there is none. The aggregate job **`verify`** still runs on every PR as a backup, but it is not required (see below). |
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

On macOS, `tools/check.sh` exits with code 3 before Gradle unless
`DG_ALLOW_MAC_GRADLE=1` is set, because the project's Mac is a shared machine.
The pre-push hook treats that skip as a pass and prints a note, so the push goes
through and CI runs the checks. Re-run `tools/check.sh --install-hook` to
refresh a hook installed before this change.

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

## The required check: `local-verified`

Since 2026-12-01, by the owner's decision, the only required status check on
`main` is **`local-verified`**. It is posted by the local check, or by
GitHub Actions when `verify` passes on a pull request from this repository
(not from a fork). `verify` itself does not block merging. `strict` is off, and linear history and conversation
resolution stay required.

Before merging a PR, run on its branch:

```powershell
powershell -ExecutionPolicy Bypass -File tools\check.ps1 -PublishStatus
```

```bash
tools/check.sh --publish-status
```

- The script posts only when the working tree is clean, `HEAD` is already
  pushed, and `HEAD` is unchanged at the end of the run. The status goes on
  that exact SHA, and its description names the machine, the duration and the
  SHA. A new push needs a new run.
- On Windows the description says that the `tools/` Python tests did not run.
  `verify` covers them; look at it before merging a change to `tools/`.
- **It is trust-based.** Anyone with write access, and any token that can write
  commit statuses (including a workflow given `statuses: write`), can post
  `local-verified`, and nothing proves which code ran. Two workflow jobs have
  `statuses: write`, each posting only on one exact SHA:
  - the `verify` job of Android CI, when it succeeds, on the PR head (or the
    pushed commit), described "satisfied by CI verify". It is skipped for fork
    PRs, whose token cannot write statuses anyway.
  - `publish-pilot-release.yml`, on its own generated metadata commit after the
    metadata-only check ([pilot-release-automation.md](pilot-release-automation.md)).

  Give no other workflow `statuses: write`. Note that a same-repo PR runs its
  own version of the workflow, so an author with write access could post the
  status; that author could already post it with `gh`. If `verify` is red on a PR, do not merge it until you
  understand why, even when `local-verified` is green.
- **Whichever finishes first.** Since 2026-12-02, by the owner's decision, a
  green `verify` also posts `local-verified`. The local check and CI both
  satisfy the required check, and the status description shows which one did.
- To go back to CI-enforced merging, set the required check to `verify` with
  app "GitHub Actions" in the branch protection for `main`.

### בעברית

מאז 1 בדצמבר 2026, בהחלטת הבעלים, הבדיקה החובה היחידה ב-`main` היא
**`local-verified`**. את הסטטוס הזה מפרסמת הבדיקה המקומית, ולא GitHub Actions.
`verify` של Actions ממשיך לרוץ על כל PR כגיבוי, אבל לא חוסם מיזוג. `strict` כבוי,
והיסטוריה לינארית ופתרון שיחות עדיין נדרשים.

לפני מיזוג, מריצים על הענף של ה-PR:
`tools\check.ps1 -PublishStatus` ב-Windows, או `tools/check.sh --publish-status`
ב-macOS וב-Linux.

- הסקריפט מפרסם רק אם עץ העבודה נקי, ה-`HEAD` כבר נדחף ולא השתנה במהלך הריצה.
  הסטטוס נרשם על ה-SHA המדויק, עם שם המחשב, משך הריצה וה-SHA. אחרי כל דחיפה
  צריך ריצה חדשה.
- ב-Windows התיאור מציין שבדיקות ה-Python של `tools/` לא רצו. `verify` מכסה
  אותן, אז לפני מיזוג שינוי ב-`tools/` כדאי להסתכל עליו.
- **זה מבוסס אמון.** כל מי שיש לו הרשאת כתיבה, וכל טוקן שיכול לכתוב סטטוסים, יכול
  לפרסם `local-verified`, ושום דבר לא מוכיח איזה קוד רץ. לשני jobs בלבד יש
  הרשאת `statuses: write`, וכל אחד מפרסם רק על SHA אחד מדויק:
  - ה-job `verify` של Android CI, כשהוא מצליח, על ה-head של ה-PR (או על הקומיט שנדחף), עם
    התיאור "satisfied by CI verify". ב-PR מ-fork הוא מדולג, וממילא הטוקן שם לא יכול לכתוב סטטוסים.
  - `publish-pilot-release.yml`, על קומיט ה-metadata שהוא עצמו יצר, אחרי בדיקת ה-metadata.

  לא נותנים את ההרשאה הזאת לשום workflow אחר. אם `verify` אדום, לא ממזגים לפני שמבינים למה, גם כש-`local-verified` ירוק.
- **מי שמסיים ראשון.** מאז 2 בדצמבר 2026, בהחלטת הבעלים, `verify` ירוק מפרסם גם
  `local-verified`. גם הבדיקה המקומית וגם ה-CI מספקות את הבדיקה החובה, והתיאור
  של הסטטוס מראה מי מהן.
- כדי לחזור למיזוג שנאכף על ידי CI: בהגנת הענף `main` קובעים את הבדיקה החובה
  ל-`verify` של האפליקציה "GitHub Actions".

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

- [Local release fallback](release-local.md) ([ADR 44](adr/0044-local-release-fallback.md), accepted)
- [ADR index](adr/README.md)
