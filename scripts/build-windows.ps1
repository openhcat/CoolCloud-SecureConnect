# Build the Windows client and, when Inno Setup is installed, its installer.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Host "Building CoolCloud SecureConnect (Windows)…"
cargo build --release

$dist = Join-Path (Get-Location) "dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Copy-Item "target\release\secureconnect.exe" (Join-Path $dist "secureconnect.exe") -Force

$iscc = Get-Command iscc -ErrorAction SilentlyContinue
if ($iscc) {
  Write-Host "Building installer with Inno Setup…"
  & $iscc.Source "packaging\secureconnect.iss"
  Write-Host "Installer written to dist\CoolCloud-SecureConnect-Setup.exe"
} else {
  Write-Warning "Inno Setup (iscc) was not found. The portable dist\secureconnect.exe is ready; install Inno Setup 6 to build the .exe installer."
}

Write-Host "Sign the binary and installer before distributing them."
