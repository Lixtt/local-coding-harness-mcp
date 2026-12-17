<#
.SYNOPSIS
  Native Windows PowerShell Launcher for Local Coding Harness MCP (PowerShell 5.1 / 7+)
.EXAMPLE
  .\scripts\start_harness.ps1 -Workspace "D:\Projects\my-repo" -Mode code_writer -Port 8765
#>
param(
    [string]$Workspace = $(if ($env:HARNESS_WORKSPACE) { $env:HARNESS_WORKSPACE } else { (Get-Location).Path }),
    [ValidateSet("architect", "code_writer", "full")]
    [string]$Mode = $(if ($env:HARNESS_MODE) { $env:HARNESS_MODE } else { "code_writer" }),
    [string]$BindHost = $(if ($env:HARNESS_HOST) { $env:HARNESS_HOST } else { "127.0.0.1" }),
    [int]$Port = $(if ($env:HARNESS_PORT) { [int]$env:HARNESS_PORT } else { 8765 })
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $RepoRoot ".env"

# Load .env if present
if (Test-Path $EnvFile) {
    Get-Content $EnvFile -Encoding UTF8 | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $parts = $line.Split("=", 2)
            $k = $parts[0].Trim()
            $v = $parts[1].Trim().Trim('"').Trim("'")
            if (-not [Environment]::GetEnvironmentVariable($k)) {
                [Environment]::SetEnvironmentVariable($k, $v, "Process")
            }
        }
    }
}

# Auto-generate high-entropy secrets via Python if not set (no OpenSSL required on Windows)
if (-not $env:HARNESS_URL_SECRET) {
    $env:HARNESS_URL_SECRET = python -c "import secrets; print('sec_' + secrets.token_hex(16))"
    Write-Host "[Init] Generated HARNESS_URL_SECRET=$($env:HARNESS_URL_SECRET)" -ForegroundColor Cyan
}
if (-not $env:HARNESS_AUTH_TOKEN) {
    $env:HARNESS_AUTH_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
    Write-Host "[Init] Generated HARNESS_AUTH_TOKEN=$($env:HARNESS_AUTH_TOKEN)" -ForegroundColor Cyan
}

$ServerScript = Join-Path $RepoRoot "src\harness_server.py"

if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "[Windows] Launching via uv (ConPTY + FastMCP auto-managed)..." -ForegroundColor Green
    & uv run $ServerScript `
        --workspace $Workspace `
        --mode $Mode `
        --transport http `
        --host $BindHost `
        --port $Port
} else {
    Write-Host "[Windows] `uv` not found; launching via current python environment..." -ForegroundColor Yellow
    & python $ServerScript `
        --workspace $Workspace `
        --mode $Mode `
        --transport http `
        --host $BindHost `
        --port $Port
}
