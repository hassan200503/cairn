# Build the Cairn Windows installer.
#
# Prerequisites: uv (project deps), PyInstaller in the project venv
# (`uv pip install pyinstaller`), and Inno Setup 6 (ISCC.exe).
#
# Usage:  powershell -File tools/installer/build.ps1 [-Iscc "path\to\ISCC.exe"]
#
# The output is tools/installer/installer/CairnSetup-<version>.exe. It ships the
# PyInstaller onedir console build and is unsigned; SmartScreen will warn on
# first run until the publisher certificate exists (see docs/KNOWN_UNKNOWNS.md).
# Onedir keeps simulator subprocess startup fast; each invocation would otherwise
# re-extract a onefile archive.

param(
    [string]$Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

# The version comes from pyproject.toml, one source of truth.
$version = (Select-String -Path pyproject.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
Write-Host "building Cairn $version"

# 1. PyInstaller onedir console build, with the UI's static assets bundled.
uv run pyinstaller --onedir --name cairn --paths src `
    --add-data "src/cairn/ui/static;cairn/ui/static" `
    --noconfirm tools/installer/launch.py
if ($LASTEXITCODE -ne 0) { throw "pyinstaller failed" }

# Smoke-check the packaged binary and the frozen simulator dispatch before
# wrapping it in the installer.
& dist\cairn\cairn.exe version
if ($LASTEXITCODE -ne 0) { throw "packaged cairn.exe does not run" }
$probeJson = (& dist\cairn\cairn.exe probe --simulate tests\fixtures\fastboot\pixel8_getvar_all.json --json) -join "`n"
if ($probeJson -notmatch '"kind":\s*"simulated"' -or $probeJson -notmatch '"name":\s*"product"') {
    throw "packaged simulator dispatch failed"
}

# 2. Inno Setup wrapper.
New-Item -ItemType Directory -Force -Path tools/installer/dist | Out-Null
if (Test-Path tools\installer\dist\cairn) {
    Remove-Item -Recurse -Force tools\installer\dist\cairn
}
Copy-Item dist\cairn tools\installer\dist\cairn -Recurse -Force
& $Iscc /DCairnVersion=$version tools/installer/cairn.iss
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }

Write-Host "installer: tools/installer/installer/CairnSetup-$version.exe"
