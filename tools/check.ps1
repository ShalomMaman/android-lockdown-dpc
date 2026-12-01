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

function Find-FirstPath([string[]]$candidates) {
    foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { return (Resolve-Path $c).Path } }
    return $null
}

if (-not $env:JAVA_HOME) {
    $jdk = Get-ChildItem 'C:\Program Files\Eclipse Adoptium' -Directory -Filter 'jdk-17*' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if ($jdk) { $env:JAVA_HOME = $jdk.FullName }
}
if (-not $env:JAVA_HOME) { throw 'JDK 17 not found. Set JAVA_HOME.' }

$sdk = $env:ANDROID_HOME
if (-not $sdk -and (Test-Path "$root\local.properties")) {
    $line = Select-String -Path "$root\local.properties" -Pattern '^sdk\.dir=(.+)$' | Select-Object -First 1
    if ($line) { $sdk = $line.Matches[0].Groups[1].Value -replace '\\\\', '\' -replace '\\:', ':' }
}
if (-not $sdk) { $sdk = Find-FirstPath @($env:ANDROID_SDK_ROOT, 'C:\Android\Sdk', "$env:LOCALAPPDATA\Android\Sdk") }
if (-not $sdk) { throw 'Android SDK not found. Set ANDROID_HOME.' }
$env:ANDROID_HOME = $sdk
# The Python verifiers look for aapt2, dexdump and apksigner via PATH or
# ANDROID_SDK_ROOT. Their SDK glob does not add '.exe', so put the newest
# build-tools directory on PATH.
$env:ANDROID_SDK_ROOT = $sdk
$buildTools = Get-ChildItem "$sdk\build-tools" -Directory -ErrorAction SilentlyContinue |
    Sort-Object { [version]($_.Name -replace '[^0-9.].*$', '') } -Descending | Select-Object -First 1
if (-not $buildTools) { throw "No build-tools in $sdk. Install one with sdkmanager." }

# Line endings: some tests split sources on "\n". .gitattributes makes every
# checkout LF. A clone made before that file existed can still hold CRLF files.
$crlf = git ls-files --eol -- '*.kt' '*.java' '*.xml' | Select-String 'w/crlf' | Select-Object -First 1
if ($crlf) {
    Write-Error ("This checkout has CRLF source files (e.g. {0}). On a clean tree run: git rm -r --cached -q . ; git reset -q --hard" -f ($crlf.Line -split '\s+')[-1])
    exit 2
}

# Several sessions share this machine. Never call 'gradlew --stop' here: that
# would kill other sessions' Gradle daemons.

# A real Python 3 (not the Microsoft Store alias), exposed as python3.exe.
$python = $null
foreach ($cmd in @('python3', 'python')) {
    $found = Get-Command $cmd -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
    if ($found) { $python = $found.Source; break }
}
if (-not $python) {
    $python = Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $python) { throw 'Python 3 not found. Install it from python.org.' }
$venv = "$root\.gradle\check-python"
if (-not (Test-Path "$venv\Scripts\python3.exe")) {
    & $python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the check venv.' }
    Copy-Item "$venv\Scripts\python.exe" "$venv\Scripts\python3.exe"
}
$env:PATH = "$venv\Scripts;$env:JAVA_HOME\bin;$($buildTools.FullName);$env:PATH"
# Windows dexdump.exe (build-tools 36 and 37) cannot open a DEX inside an APK:
# "Failed anonymous mmap ... Invalid argument". It reads an extracted .dex fine.
# A local shim in the venv (first on PATH, so the verifiers' shutil.which finds
# it) extracts classes*.dex to a temp folder and passes those to the real
# dexdump. The verifiers themselves are unchanged; CI uses dexdump directly.
$realDexdump = Join-Path $buildTools.FullName 'dexdump.exe'
Set-Content -Encoding ascii -Path "$venv\Scripts\dexdump_shim.py" -Value @"
import re, shutil, subprocess, sys, tempfile, zipfile
REAL = r'$realDexdump'
args, tmp = [], tempfile.mkdtemp(prefix='dexdump-')
try:
    for arg in sys.argv[1:]:
        if arg.lower().endswith('.apk'):
            with zipfile.ZipFile(arg) as apk:
                dexes = sorted((n for n in apk.namelist() if re.fullmatch(r'classes\d*\.dex', n)),
                               key=lambda n: int(re.sub(r'\D', '', n) or 1))
                apk.extractall(tmp, dexes)
            args += [f'{tmp}\\{n}' for n in dexes]
        else:
            args.append(arg)
    sys.exit(subprocess.call([REAL] + args))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
"@
Set-Content -Encoding ascii -Path "$venv\Scripts\dexdump.cmd" -Value '@"%~dp0python.exe" "%~dp0dexdump_shim.py" %*'
# The verifiers read aapt2 output as text. Without this, Python decodes it with
# the ANSI code page (for example cp1255 on a Hebrew Windows) and fails.
$env:PYTHONUTF8 = '1'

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
    lintRelease verifyRemoteTestIsolation verifyReleaseHardening verifyChannelDisabledRelease
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# The publisher tests in tools/ need POSIX file APIs (os.fchmod, O_NOFOLLOW)
# by design, so they cannot run on native Windows. CI runs them on Linux;
# tools/check.sh runs them on macOS/Linux. This script says so instead of
# pretending they passed.
Write-Warning 'Skipping the tools/ Python tests: they need POSIX (CI and tools/check.sh run them).'

$env:DEVICE_GUARD_UPDATE_MANIFEST_URL = 'http://attacker.invalid/latest.json'
& "$root\gradlew.bat" -I gradle/pilot-update.init.gradle.kts @flags verifyPilotChannelForCi verifyReleaseHardening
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
