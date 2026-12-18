<#
.SYNOPSIS
  Native Windows PowerShell Foreground Launcher for Local Coding Harness MCP (v0.4.0)
  Reuses persistent `.env` (bootstrapping once via `remote-access\bootstrap.py` if missing).
.EXAMPLE
  .\scripts\start_harness.ps1 -Workspace "D:\Projects\my-repo" -Mode code_writer -Port 8765
#>
param(
    [string]$Workspace = '',
    [ValidateSet('', 'architect', 'code_writer', 'full')]
    [string]$Mode = '',
    [string]$BindHost = '',
    [int]$Port = 0,
    [string]$NodeName = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $RepoRoot '.env'
$VenvPython = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$PyExe = if (Test-Path -LiteralPath $VenvPython) { $VenvPython } else { 'python' }

if (-not (Test-Path -LiteralPath $EnvFile)) {
    $InitWs = if ($Workspace) { $Workspace } else { (Get-Location).Path }
    $InitMode = if ($Mode) { $Mode } else { 'code_writer' }
    $InitPort = if ($Port -gt 0) { $Port } else { 8765 }
    $BootArgs = @((Join-Path $RepoRoot 'remote-access\bootstrap.py'), '--workspace', $InitWs, '--mode', $InitMode, '--port', [string]$InitPort)
    if ($NodeName) { $BootArgs += @('--node-name', $NodeName) }
    & $PyExe @BootArgs
}

if (Test-Path -LiteralPath $EnvFile) {
    Get-Content -LiteralPath $EnvFile -Encoding UTF8 | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith('#') -and $line.Contains('=')) {
            $parts = $line.Split('=', 2)
            $k = $parts[0].Trim()
            $v = $parts[1].Trim().Trim('"').Trim("'")
            if ($k -and -not [Environment]::GetEnvironmentVariable($k, 'Process')) {
                [Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }
    }
}

$FinalWs = if ($Workspace) { $Workspace } elseif ($env:HARNESS_WORKSPACE) { $env:HARNESS_WORKSPACE } else { (Get-Location).Path }
$FinalMode = if ($Mode) { $Mode } elseif ($env:HARNESS_MODE) { $env:HARNESS_MODE } else { 'code_writer' }
$FinalHost = if ($BindHost) { $BindHost } elseif ($env:HARNESS_HOST) { $env:HARNESS_HOST } else { '127.0.0.1' }
$FinalPort = if ($Port -gt 0) { $Port } elseif ($env:HARNESS_PORT) { [int]$env:HARNESS_PORT } else { 8765 }
$FinalNode = if ($NodeName) { $NodeName } elseif ($env:HARNESS_NODE_NAME) { $env:HARNESS_NODE_NAME } else { '' }

if (-not $env:HARNESS_URL_SECRET -and -not $env:HARNESS_AUTH_TOKEN) {
    $env:HARNESS_URL_SECRET = & $PyExe -c "import secrets; print('sec_' + secrets.token_hex(32))"
    Write-Host '[Init] Generated ephemeral HARNESS_URL_SECRET (run remote-access\bootstrap.py to persist).' -ForegroundColor Yellow
}

$ServerScript = Join-Path $RepoRoot 'src\harness_server.py'
$ServerArgs = @(
    $ServerScript,
    '--workspace', $FinalWs,
    '--mode', $FinalMode,
    '--transport', 'http',
    '--host', $FinalHost,
    '--port', [string]$FinalPort
)
if ($FinalNode) {
    $ServerArgs += @('--node-name', $FinalNode)
}
if ($env:HARNESS_ENABLE_CLI_DISPATCH -eq 'true') {
    $ServerArgs += '--enable-cli-dispatch'
}

if (Test-Path -LiteralPath $VenvPython) {
    & $VenvPython @ServerArgs
} elseif (Get-Command uv -ErrorAction SilentlyContinue) {
    & uv run @ServerArgs
} else {
    & python @ServerArgs
}
