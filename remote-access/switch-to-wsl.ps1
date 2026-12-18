<#
.SYNOPSIS
  Hand over Local Coding Harness MCP from Windows background tasks to native WSL2 `systemd --user` services.
  - Stops and unregisters Windows-side server/relay scheduled tasks (new and legacy)
  - Registers a windowless `LocalCodingHarnessWslBoot` Windows logon trigger (`wscript.exe`) so WSL2 auto-wakes on boot
  - Starts `local-harness-mcp.service` and `local-harness-relay.service` inside WSL2 and runs `harness_ctl.py doctor`
.EXAMPLE
  .\remote-access\switch-to-wsl.ps1
  .\remote-access\switch-to-wsl.ps1 -Distro Ubuntu -WslRepoPath "~/workspace/local-coding-harness-mcp"
#>
param(
    [string]$Distro = '',
    [string]$WslRepoPath = '~/workspace/local-coding-harness-mcp',
    [string]$BootTaskName = 'LocalCodingHarnessWslBoot',
    [switch]$InstallBootTriggerOnly
)

$ErrorActionPreference = 'Stop'
$RunDir = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$GatewayScript = Join-Path $RunDir 'gateway.ps1'
$InstallTasksScript = Join-Path $RunDir 'install-windows-tasks.ps1'

# Auto-detect default WSL distro if omitted
if (-not $Distro) {
    $RawList = (& wsl.exe -l -q) -replace "`0", ''
    foreach ($Line in $RawList) {
        $Candidate = $Line.Trim()
        if ($Candidate) {
            $Distro = $Candidate
            break
        }
    }
    if (-not $Distro) { throw 'No WSL2 distribution found via `wsl.exe -l -q`.' }
}

# 1. Register windowless Windows logon trigger (`wscript.exe` -> GUI subsystem, zero console flash)
$VbsPath = Join-Path $env:USERPROFILE '.local-coding-harness-wsl-boot.vbs'
$VbsContent = "CreateObject(`"WScript.Shell`").Run `"wsl.exe -d $Distro --exec /bin/true`", 0, False`r`n"
[IO.File]::WriteAllText($VbsPath, $VbsContent, [Text.UTF8Encoding]::new($false))

$WscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -StartWhenAvailable -Hidden
$Action = New-ScheduledTaskAction -Execute $WscriptExe -Argument "//B //NoLogo `"$VbsPath`""
Register-ScheduledTask -TaskName $BootTaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Registered windowless WSL2 boot trigger task '$BootTaskName' (distro: $Distro)." -ForegroundColor Green

if ($InstallBootTriggerOnly) {
    exit 0
}

# 2. Stop Windows-side server & relay processes and unregister Windows server/relay scheduled tasks
Write-Host 'Stopping Windows-side MCP server & SSH relay processes...' -ForegroundColor Cyan
& $GatewayScript -Action Stop
& $InstallTasksScript -Uninstall

Start-Sleep -Seconds 2

# 3. Start WSL2 systemd user services and run end-to-end Doctor check
# Use `--exec /bin/bash -s` with stdin piping so neither PowerShell nor a user's default `zsh` login shell strips `$` variables.
Write-Host "Starting WSL2 ($Distro) systemd user services..." -ForegroundColor Cyan
$WslScript = @'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
RAW_REPO="${1:-~/workspace/local-coding-harness-mcp}"
if [[ "$RAW_REPO" == "~" ]]; then
  REPO_DIR="$HOME"
elif [[ "$RAW_REPO" == "~/"* ]]; then
  REPO_DIR="$HOME/${RAW_REPO#"~/"}"
else
  REPO_DIR="$RAW_REPO"
fi
if [[ ! -d "$REPO_DIR" ]]; then
  echo "ERROR: WSL2 repository directory does not exist: $REPO_DIR" >&2
  exit 2
fi
cd "$REPO_DIR"
systemctl --user daemon-reload
systemctl --user enable --now local-harness-mcp.service
if [[ -f remote-access/tunnel.json || -f remote-access/relay.json ]]; then
  systemctl --user enable --now local-harness-relay.service
fi
sleep 3
systemctl --user --no-pager status local-harness-mcp.service | head -n 12 || true
if [[ -f remote-access/tunnel.json || -f remote-access/relay.json ]]; then
  systemctl --user --no-pager status local-harness-relay.service | head -n 12 || true
fi
PY_BIN=".venv/bin/python"
if [[ ! -x "$PY_BIN" ]]; then
  PY_BIN="$(command -v python3 || command -v python)"
fi
"$PY_BIN" remote-access/harness_ctl.py doctor
'@
$WslScriptLf = $WslScript -replace "`r`n", "`n"
$WslScriptLf | & wsl.exe -d $Distro --exec /bin/bash -s -- $WslRepoPath
if ($LASTEXITCODE -ne 0) {
    throw "WSL2 service startup or Doctor check reported an issue (exit code $LASTEXITCODE)."
}

Write-Host "Cutover complete! Local Coding Harness MCP is now running natively inside WSL2 ($Distro)." -ForegroundColor Green
