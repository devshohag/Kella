# Runs the elevated Windows agent checks for ROADMAP 6.2, 6.7 and 6.8 on this machine:
# service install/start/stop/recovery/uninstall and the WFP firewall add/delete rollback.
# The tests install a temporary KellaAgent service and a temporary firewall filter and
# remove both afterwards. Run from an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File agent\fixtures\windows\verify-windows.ps1
$ErrorActionPreference = 'Stop'
$agent = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$log = Join-Path $agent '.dev\windows-verify.log'
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Run as administrator) PowerShell.'
}
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw 'Go 1.24 or later is required: https://go.dev/dl/'
}

Push-Location $agent
try {
    $binary = Join-Path $env:TEMP 'kella-agent-verify.exe'
    $env:CGO_ENABLED = '0'
    & {
        "Kella Windows verification $(Get-Date -Format o)"
        "Host: $([Environment]::OSVersion.VersionString); $(go version)"
        "Commit: $(git rev-parse HEAD 2>$null)"
        go vet ./... 2>&1
        "go vet exit: $LASTEXITCODE"
        go build -o $binary ./cmd/kella-agent 2>&1
        "go build exit: $LASTEXITCODE"
        $env:KELLA_TEST_WINDOWS_SERVICE_BINARY = $binary
        go test -count=1 -v ./cmd/kella-agent ./internal/actuators ./internal/agent ./internal/collect ./internal/parsers ./internal/detect 2>&1
        "go test exit: $LASTEXITCODE"
        go test -count=1 ./... 2>&1
        "go test all exit: $LASTEXITCODE"
    } | Tee-Object -FilePath $log
}
finally {
    Pop-Location
    Remove-Item Env:KELLA_TEST_WINDOWS_SERVICE_BINARY -ErrorAction SilentlyContinue
}
Write-Host "`nResult saved to $log"
