<#
.SYNOPSIS
  Optional Native Windows GUI + Desktop + Shell MCP Bridge using open-source `dddabtc/winremote-mcp`
  Complements the Coding Harness when you also want GUI screenshots, OCR, and mouse/keyboard automation.
.EXAMPLE
  .\bridges\run_winremote_http.ps1 -Port 8090
#>
param(
    [int]$Port = 8090
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command winremote-mcp -ErrorAction SilentlyContinue)) {
    Write-Host "[WinRemote] Installing open-source winremote-mcp via pip..." -ForegroundColor Cyan
    & python -m pip install --upgrade winremote-mcp
}

if (-not $env:WINREMOTE_AUTH_KEY) {
    $env:WINREMOTE_AUTH_KEY = python -c "import secrets; print(secrets.token_hex(24))"
    Write-Host "[WinRemote] Generated Bearer Auth Key: $($env:WINREMOTE_AUTH_KEY)" -ForegroundColor Yellow
}

Write-Host "[WinRemote] Starting Streamable HTTP on http://127.0.0.1:$Port/mcp" -ForegroundColor Green
& winremote-mcp --transport http --host 127.0.0.1 --port $Port --auth-key $env:WINREMOTE_AUTH_KEY
