# Windows toolchain for tools/check.ps1 and tools/release-local.ps1. Dot-source
# it with $root set to the repository root. It sets JAVA_HOME, ANDROID_HOME,
# ANDROID_SDK_ROOT, PATH (private venv, JDK, newest build-tools) and PYTHONUTF8
# for this process only, and defines $buildTools and $venv.
# Several sessions share this machine: never call 'gradlew --stop' here.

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
