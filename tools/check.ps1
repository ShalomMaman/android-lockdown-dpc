<#
.SYNOPSIS
  One-command local check: runs what the required CI check `verify` runs.

.DESCRIPTION
  The check covers:
  - unit and Robolectric tests;
  - release lint;
  - release hardening and remote-test isolation;
  - the publisher tests;
  - the explicit pilot-channel APK check.
  The Gradle build cache and configuration cache are on. Same tasks as
  tools/check.sh and .github/workflows/android-ci.yml.

  Windows specifics handled here:
  - finds a JDK 17 and the Android SDK when JAVA_HOME and ANDROID_HOME are unset;
  - the tools/ Python unit tests need POSIX file APIs and are skipped with a
    warning; CI and tools/check.sh run them;
  - Gradle's verification tasks call `python3`, which a normal Windows Python
    install does not provide. The script makes a private venv under .gradle\
    with a python3.exe and puts it first on PATH for this run only.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\check.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\check.ps1 -InstallHook
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\check.ps1 -PublishStatus
  After a pass, posts the commit status `local-verified` (never `verify`) on
  the tested SHA. Needs a clean tree whose HEAD is pushed. See docs/ci.md.
#>
param([switch]$InstallHook, [switch]$PublishStatus)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($InstallHook) {
    & bash "$root/tools/check.sh" --install-hook
    exit $LASTEXITCODE
}

# Several sessions share this machine. Never call 'gradlew --stop' here: that
# would kill other sessions' Gradle daemons.
. "$PSScriptRoot\dev-env.ps1"


if ($PublishStatus) {
    if (git status --porcelain --untracked-files=normal) { Write-Error '-PublishStatus needs a clean working tree.'; exit 2 }
    $testedSha = (git rev-parse HEAD).Trim()
    $repo = (gh repo view --json nameWithOwner -q .nameWithOwner).Trim()
    $ErrorActionPreference = 'Continue'   # PowerShell 5.1 turns native stderr into errors
    gh api "repos/$repo/commits/$testedSha" --silent 2>$null
    $pushed = $LASTEXITCODE -eq 0
    $ErrorActionPreference = 'Stop'
    if (-not $pushed) { Write-Error "-PublishStatus needs HEAD ($testedSha) pushed to $repo first."; exit 2 }
}

# From here on, exit codes decide. Gradle and keytool write progress to stderr,
# which PowerShell 5.1 turns into terminating errors under 'Stop' whenever the
# output is redirected, for example by a git hook.
$ErrorActionPreference = 'Continue'

# Release builds fail closed without a signer; like CI, use the throwaway,
# never-distributed one.
$flags = @('-PdeviceGuardUnpublishedReleaseSigner=true', '--build-cache', '--configuration-cache', '--configuration-cache-problems=warn')
$timer = [Diagnostics.Stopwatch]::StartNew()

# Hostile ambient values, exactly as in CI: they must not reach any build.
$env:DEVICE_GUARD_UPDATE_MANIFEST_URL = 'https://attacker.invalid/latest.json'
$env:DEVICE_GUARD_UPDATE_PUBLIC_KEY = 'attacker-controlled'

& "$root\gradlew.bat" @flags testDebugUnitTest testReleaseUnitTest testRemoteTestUnitTest `
    lintRelease lintRemoteTest verifyRemoteTestIsolation verifyReleaseHardening verifyChannelDisabledRelease
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# The publisher tests in tools/ need POSIX file APIs (os.fchmod, O_NOFOLLOW)
# by design, so they cannot run on native Windows. CI runs them on Linux;
# tools/check.sh runs them on macOS/Linux. This script says so instead of
# pretending they passed.
Write-Warning 'Skipping the tools/ Python tests: they need POSIX (CI and tools/check.sh run them).'

$env:DEVICE_GUARD_UPDATE_MANIFEST_URL = 'http://attacker.invalid/latest.json'
& "$root\gradlew.bat" -I gradle/pilot-update.init.gradle.kts @flags verifyPilotChannelForCi verifyReleaseHardening test lintRelease
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ("Local verify check passed in {0:N0}s." -f $timer.Elapsed.TotalSeconds)

if ($PublishStatus) {
    if ((git status --porcelain --untracked-files=normal) -or ((git rev-parse HEAD).Trim() -ne $testedSha)) {
        Write-Error 'Tree or HEAD changed during the check; not publishing a status.'; exit 2
    }
    $description = "tools/check.ps1 passed on $env:COMPUTERNAME (Windows; tools/ py tests not run) in {0:N0}s for {1}" -f $timer.Elapsed.TotalSeconds, $testedSha.Substring(0, 12)
    if ($description.Length -gt 140) { $description = $description.Substring(0, 140) }
    gh api -X POST "repos/$repo/statuses/$testedSha" -f state=success -f context=local-verified -f "description=$description" --silent
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "Posted local-verified on $testedSha."
}
