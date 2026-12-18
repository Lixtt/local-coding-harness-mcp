<#
.SYNOPSIS
  Register or remove silent per-user logon tasks for Local Coding Harness MCP (Server + VPS Relay).
  Automatically stops and unregisters legacy `LocalCodingHarnessGemini*` scheduled tasks during migration.
.EXAMPLE
  .\remote-access\install-windows-tasks.ps1
  .\remote-access\install-windows-tasks.ps1 -Uninstall
#>
param(
    [switch]$Uninstall,
    [string]$ServerTask = 'LocalCodingHarnessServer',
    [string]$RelayTask = 'LocalCodingHarnessRelay'
)

$ErrorActionPreference = 'Stop'
$RunDir = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$ProjectRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $RunDir)).Path
$LegacyTasks = @(
    'LocalCodingHarnessGeminiServer',
    'LocalCodingHarnessGeminiVpsRelay',
    'LocalCodingHarnessGeminiTunnel'
)

function Remove-LegacyTasks {
    foreach ($LegacyName in $LegacyTasks) {
        $Existing = Get-ScheduledTask -TaskName $LegacyName -ErrorAction SilentlyContinue
        if ($Existing) {
            Stop-ScheduledTask -TaskName $LegacyName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $LegacyName -Confirm:$false -ErrorAction SilentlyContinue
            Write-Host "Migrated/cleaned legacy scheduled task '$LegacyName'." -ForegroundColor Cyan
        }
    }
}

if ($Uninstall) {
    foreach ($Name in @($ServerTask, $RelayTask)) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    }
    Remove-LegacyTasks
    Write-Host "Removed MCP scheduled tasks ('$ServerTask', '$RelayTask', and any legacy tasks)."
    Write-Host 'If background processes are still active, run .\remote-access\gateway.ps1 -Action Stop.'
    exit 0
}

$Pythonw = Join-Path $ProjectRoot '.venv\Scripts\pythonw.exe'
$ServerRunner = Join-Path $RunDir 'server_runner.py'
$RelayRunner = Join-Path $RunDir 'relay_runner.py'
$TunnelRunner = Join-Path $RunDir 'tunnel_runner.py'
$EnvFile = Join-Path $ProjectRoot '.env'
$RelayFile = Join-Path $RunDir 'relay.json'
$TunnelFile = Join-Path $RunDir 'tunnel.json'

if (-not (Test-Path -LiteralPath $Pythonw)) {
    throw "Missing $Pythonw. Create the venv with: uv sync --no-install-project --python 3.12"
}
if (-not (Test-Path -LiteralPath $ServerRunner)) { throw "Missing $ServerRunner" }
if (-not (Test-Path -LiteralPath $RelayRunner)) { throw "Missing $RelayRunner" }
if (-not (Test-Path -LiteralPath $EnvFile)) {
    throw 'Missing .env. Run: .venv\Scripts\python.exe remote-access\bootstrap.py --workspace D:\path\to\project'
}

# Migrate legacy `gemini-access` runtime files if `remote-access` does not have them yet
$LegacyDir = Join-Path $ProjectRoot 'gemini-access'
foreach ($RuntimeItem in @('relay.json', 'ngrok.yml', 'current-url.txt')) {
    $SrcItem = Join-Path $LegacyDir $RuntimeItem
    $DstItem = Join-Path $RunDir $RuntimeItem
    if ((Test-Path -LiteralPath $SrcItem) -and -not (Test-Path -LiteralPath $DstItem)) {
        Copy-Item -LiteralPath $SrcItem -Destination $DstItem -Force
        Write-Host "Copied runtime config '$RuntimeItem' from legacy gemini-access\ to remote-access\." -ForegroundColor Cyan
    }
}

# Smoothly stop and unregister legacy `LocalCodingHarnessGemini*` tasks before registering universal tasks
Remove-LegacyTasks

$ActiveTunnelScript = if (Test-Path -LiteralPath $TunnelFile) { $TunnelRunner } elseif (Test-Path -LiteralPath $RelayFile) { $RelayRunner } else { $TunnelRunner }
if (-not ((Test-Path -LiteralPath $TunnelFile) -or (Test-Path -LiteralPath $RelayFile))) {
    Write-Host 'Note: Neither tunnel.json nor relay.json is present (local-only mode). Run `harness_ctl.py use-tunnel` anytime to enable Cloudflare/ngrok/Tailscale/VPS.' -ForegroundColor Yellow
}

$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -DontStopOnIdleEnd -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable -Hidden

$ServerAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "-X utf8 `"$ServerRunner`"" -WorkingDirectory $RunDir
$RelayAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "-X utf8 `"$ActiveTunnelScript`"" -WorkingDirectory $RunDir

Register-ScheduledTask -TaskName $ServerTask -Action $ServerAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Register-ScheduledTask -TaskName $RelayTask -Action $RelayAction -Trigger $Trigger -Settings $Settings -Force | Out-Null

Write-Host "Registered windowless tasks '$ServerTask' and '$RelayTask'." -ForegroundColor Green
Write-Host 'Start or switch over cleanly with: .\remote-access\gateway.ps1 -Action Restart'
