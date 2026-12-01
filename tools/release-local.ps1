<#
.SYNOPSIS
  Local pilot release fallback (ADR 44), for use only when GitHub Actions is
  unavailable. The `Publish Pilot Release` workflow stays the normal path.

.DESCRIPTION
  Runs tools/release_local.py with the same Windows toolchain as
  tools/check.ps1: JDK 17, Android SDK build-tools, a private Python venv,
  and openssl from Git for Windows.

  The release keys are read from Windows Credential Manager, never from files.
  The script refuses to run until the owner has imported them once. See
  docs/release-local.md.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\release-local.ps1 -ImportKeys -Keystore D:\pilot.keystore -MetadataKey D:\pilot-update.pem
  One-time owner step. Prompts for the passwords.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\release-local.ps1 -DryRun
  Runs every gate and publishes nothing.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\release-local.ps1 -Notes "Fixes the Wi-Fi screen"
#>
param(
    [switch]$ImportKeys, [string]$Keystore, [string]$MetadataKey,
    [switch]$CheckKeys, [switch]$DryRun, [string]$Notes = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Several sessions share this machine. Never call 'gradlew --stop' here.
. "$PSScriptRoot\dev-env.ps1"

# publish_update.py signs with the openssl CLI, which Git for Windows ships.
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    $gitOpenssl = 'C:\Program Files\Git\usr\bin'
    if (Test-Path "$gitOpenssl\openssl.exe") { $env:PATH = "$env:PATH;$gitOpenssl" }
    else { throw 'openssl not found. Install Git for Windows or add openssl to PATH.' }
}

$ErrorActionPreference = 'Continue'   # exit codes decide from here on
if ($ImportKeys) {
    if (-not $Keystore -or -not $MetadataKey) { throw '-ImportKeys needs -Keystore and -MetadataKey.' }
    & python3 tools/release_local.py import-keys --keystore $Keystore --metadata-key $MetadataKey
} elseif ($CheckKeys) {
    & python3 tools/release_local.py check-keys
} else {
    $releaseArgs = @('tools/release_local.py', 'release')
    if ($DryRun) { $releaseArgs += '--dry-run' }
    if ($Notes) { $releaseArgs += @('--notes', $Notes) }
    & python3 @releaseArgs
}
exit $LASTEXITCODE
