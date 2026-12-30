<#
.SYNOPSIS
  Manage Local Coding Harness MCP Windows background services, VPS relay, configuration, and Doctor checks.
.EXAMPLE
  .\remote-access\gateway.ps1 -Action Status
  .\remote-access\gateway.ps1 -Action Restart
  .\remote-access\gateway.ps1 -Action Doctor
  .\remote-access\gateway.ps1 -Action ShowUrl -Reveal
  .\remote-access\gateway.ps1 -Action Configure -Workspace D:\Projects\demo -Mode code_writer -NodeName win-dev
#>
param(
    [ValidateSet('Status', 'Start', 'Stop', 'Restart', 'RestartServer', 'RestartTunnel', 'Configure', 'ShowUrl', 'ClientConfig', 'Doctor')]
    [string]$Action = 'Status',
    [string]$Workspace = '',
    [ValidateSet('', 'architect', 'code_writer', 'full')]
    [string]$Mode = '',
    [ValidateSet('', 'standard', 'trusted')]
    [string]$AnnotationProfile = '',
    [int]$Port = 0,
    [string]$NodeName = '',
    [switch]$Reveal
)

$ErrorActionPreference = 'Stop'
$RunDir = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$ProjectRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $RunDir)).Path
$LegacyRunDir = Join-Path $ProjectRoot 'gemini-access'
$EnvFile = Join-Path $ProjectRoot '.env'
$RelayFile = Join-Path $RunDir 'relay.json'
$TunnelFile = Join-Path $RunDir 'tunnel.json'
$LegacyRelayFile = Join-Path $LegacyRunDir 'relay.json'
$UrlFile = Join-Path $RunDir 'current-url.txt'
$LogDir = Join-Path $RunDir 'logs'
$LegacyLogDir = Join-Path $LegacyRunDir 'logs'
$HarnessCtl = Join-Path $RunDir 'harness_ctl.py'

$ServerTask = 'LocalCodingHarnessServer'
$TunnelTask = 'LocalCodingHarnessRelay'
$LegacyServerTasks = @('LocalCodingHarnessGeminiServer')
$LegacyTunnelTasks = @('LocalCodingHarnessGeminiVpsRelay', 'LocalCodingHarnessGeminiTunnel')

function Get-PythonExe {
    $VenvPy = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $VenvPy) { return $VenvPy }
    $SysPy = Get-Command python -ErrorAction SilentlyContinue
    if ($SysPy) { return $SysPy.Source }
    throw "Python interpreter not found in $VenvPy or PATH."
}

function Read-EnvConfig {
    $Map = @{}
    if (Test-Path -LiteralPath $EnvFile) {
        foreach ($Raw in (Get-Content -LiteralPath $EnvFile -Encoding UTF8)) {
            $Line = $Raw.Trim()
            if ($Line -and -not $Line.StartsWith('#') -and $Line.Contains('=')) {
                $Parts = $Line.Split('=', 2)
                $K = $Parts[0].Trim()
                $V = $Parts[1].Trim().Trim('"').Trim("'")
                if ($K) { $Map[$K] = $V }
            }
        }
    }
    return $Map
}

function Read-RelayConfig {
    foreach ($Candidate in @($RelayFile, $LegacyRelayFile)) {
        if (Test-Path -LiteralPath $Candidate) {
            try {
                return (Get-Content -LiteralPath $Candidate -Raw -Encoding UTF8 | ConvertFrom-Json)
            } catch {
                return $null
            }
        }
    }
    return $null
}

function Stop-ProcessTreeById {
    param([int]$TargetPid)
    if ($TargetPid -le 0 -or $TargetPid -eq $PID) { return }
    $Children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $TargetPid" -ErrorAction SilentlyContinue
    foreach ($Child in $Children) {
        Stop-ProcessTreeById -TargetPid ([int]$Child.ProcessId)
    }
    Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
}

function Stop-ByPidFiles {
    param([string[]]$PidFileNames)
    foreach ($Dir in @($LogDir, $LegacyLogDir)) {
        foreach ($Name in $PidFileNames) {
            $PidPath = Join-Path $Dir $Name
            if (Test-Path -LiteralPath $PidPath) {
                try {
                    $RawPid = (Get-Content -LiteralPath $PidPath -Raw -Encoding UTF8).Trim()
                    if ($RawPid -match '^\d+$') {
                        Stop-ProcessTreeById -TargetPid ([int]$RawPid)
                    }
                } catch {}
                Remove-Item -LiteralPath $PidPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Test-CommandMatchesProject {
    param([string]$CommandLine)
    if (-not $CommandLine) { return $false }
    $NormCmd = $CommandLine.Replace('/', '\')
    $EscRoot = [regex]::Escape($ProjectRoot.TrimEnd('\'))
    return ($NormCmd -imatch $EscRoot)
}

function Wait-TasksStopped {
    param([string[]]$Names, [int]$TimeoutSec = 15)
    $Deadline = (Get-Date).AddSeconds($TimeoutSec)
    foreach ($Name in $Names) {
        $T = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if (-not $T) { continue }
        while ($T.State -eq 'Running' -and (Get-Date) -lt $Deadline) {
            Start-Sleep -Milliseconds 250
            $T = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            if (-not $T) { break }
        }
    }
}

function Stop-ServerProcesses {
    foreach ($Name in (@($ServerTask) + $LegacyServerTasks)) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    }
    # Stop-ScheduledTask is asynchronous: wait for tasks to reach Ready before force-killing or restarting,
    # otherwise `MultipleInstances IgnoreNew` silently drops the subsequent Start-ScheduledTask call.
    Wait-TasksStopped -Names (@($ServerTask) + $LegacyServerTasks)
    Stop-ByPidFiles -PidFileNames @('server.pid', 'server-child.pid')

    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and
        $_.Name -in @('python.exe', 'pythonw.exe') -and
        (Test-CommandMatchesProject -CommandLine $_.CommandLine) -and
        ($_.CommandLine -match 'server_runner\.py|harness_server\.py')
    } | ForEach-Object {
        Stop-ProcessTreeById -TargetPid ([int]$_.ProcessId)
    }
}

function Stop-TunnelProcesses {
    $EnvMap = Read-EnvConfig
    $LocalPort = if ($EnvMap.ContainsKey('HARNESS_PORT') -and $EnvMap['HARNESS_PORT']) { $EnvMap['HARNESS_PORT'] } else { '8765' }
    $RelayCfg = Read-RelayConfig
    $RemotePort = if ($RelayCfg -and $RelayCfg.remote_port) { [string]$RelayCfg.remote_port } else { '' }
    $BindHost = if ($RelayCfg -and $RelayCfg.bind_host) { [string]$RelayCfg.bind_host } else { '127.0.0.1' }
    $SshTarget = if ($RelayCfg -and $RelayCfg.ssh_target) { [string]$RelayCfg.ssh_target } else { '' }

    foreach ($Name in (@($TunnelTask) + $LegacyTunnelTasks)) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    }
    Wait-TasksStopped -Names (@($TunnelTask) + $LegacyTunnelTasks)
    Stop-ByPidFiles -PidFileNames @('tunnel.pid', 'tunnel-child.pid', 'relay.pid', 'relay-child.pid', 'ngrok.pid', 'ngrok-child.pid')

    $ForwardSpec = if ($RemotePort) { "${BindHost}:${RemotePort}:127.0.0.1:${LocalPort}" } else { '' }

    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        if ($_.ProcessId -eq $PID) { return $false }
        $Cmd = [string]$_.CommandLine
        if (-not $Cmd) { return $false }

        if ($_.Name -in @('python.exe', 'pythonw.exe') -and (Test-CommandMatchesProject -CommandLine $Cmd)) {
            if ($Cmd -match 'tunnel_runner\.py|relay_runner\.py|ngrok_runner\.py|ws_tunnel_client\.py') { return $true }
        }
        if ($_.Name -in @('ngrok.exe', 'cloudflared.exe') -and (Test-CommandMatchesProject -CommandLine $Cmd)) {
            return $true
        }
        if ($_.Name -eq 'ssh.exe') {
            if ($ForwardSpec -and $Cmd.Contains($ForwardSpec)) { return $true }
            if ($SshTarget -and $Cmd.Contains(":127.0.0.1:${LocalPort}") -and $Cmd.Contains($SshTarget)) { return $true }
        }
        return $false
    } | ForEach-Object {
        Stop-ProcessTreeById -TargetPid ([int]$_.ProcessId)
    }
}

function Remove-ResidualLegacyTasksIfMigrated {
    $NewServerInstalled = $null -ne (Get-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue)
    if ($NewServerInstalled) {
        foreach ($LegacyName in ($LegacyServerTasks + $LegacyTunnelTasks)) {
            $Old = Get-ScheduledTask -TaskName $LegacyName -ErrorAction SilentlyContinue
            if ($Old) {
                Stop-ScheduledTask -TaskName $LegacyName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $LegacyName -Confirm:$false -ErrorAction SilentlyContinue
                Write-Host "Unregistered superseded legacy task '$LegacyName'." -ForegroundColor Cyan
            }
        }
    }
}

if ($Action -eq 'Doctor') {
    $Py = Get-PythonExe
    & $Py -X utf8 $HarnessCtl doctor
    exit $LASTEXITCODE
}

if ($Action -eq 'ShowUrl') {
    $Py = Get-PythonExe
    if ($Reveal) {
        & $Py -X utf8 $HarnessCtl show-url --reveal
    } else {
        & $Py -X utf8 $HarnessCtl show-url
    }
    exit $LASTEXITCODE
}

if ($Action -eq 'ClientConfig') {
    $Py = Get-PythonExe
    if ($Reveal) {
        & $Py -X utf8 $HarnessCtl client-config --reveal
    } else {
        & $Py -X utf8 $HarnessCtl client-config
    }
    exit $LASTEXITCODE
}

if ($Action -eq 'Configure') {
    $Py = Get-PythonExe
    $CfgArgs = @('-X', 'utf8', $HarnessCtl, 'configure')
    if ($Workspace) { $CfgArgs += @('--workspace', $Workspace) }
    if ($Mode) { $CfgArgs += @('--mode', $Mode) }
    if ($AnnotationProfile) { $CfgArgs += @('--annotation-profile', $AnnotationProfile) }
    if ($Port -gt 0) { $CfgArgs += @('--port', [string]$Port) }
    if ($NodeName) { $CfgArgs += @('--node-name', $NodeName) }
    if ($CfgArgs.Count -le 4) {
        throw 'Provide at least one of -Workspace, -Mode, -AnnotationProfile, -Port, or -NodeName when using -Action Configure.'
    }
    & $Py @CfgArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Action = 'RestartServer'
}

function Wait-TaskRunning {
    param([string]$Name, [int]$TimeoutSec = 10)
    $Deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $Deadline) {
        $T = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if ($T -and $T.State -eq 'Running') { return $true }
        Start-Sleep -Milliseconds 300
    }
    Write-Warning "Scheduled task '$Name' did not enter Running state within ${TimeoutSec}s."
    return $false
}

if ($Action -eq 'RestartServer') {
    Remove-ResidualLegacyTasksIfMigrated
    Stop-ServerProcesses
    Start-Sleep -Seconds 1
    Start-ScheduledTask -TaskName $ServerTask
    Wait-TaskRunning -Name $ServerTask | Out-Null
    Write-Host "Restarted '$ServerTask' (relay tunnel left running)."
}

if ($Action -eq 'RestartTunnel') {
    Remove-ResidualLegacyTasksIfMigrated
    Stop-TunnelProcesses
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName $TunnelTask
    Write-Host "Restarted '$TunnelTask' (local MCP server left running)."
}

if ($Action -eq 'Restart') {
    Remove-ResidualLegacyTasksIfMigrated
    Stop-ServerProcesses
    Stop-TunnelProcesses
    Start-Sleep -Seconds 2
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName $ServerTask
    Wait-TaskRunning -Name $ServerTask | Out-Null
    $HasTunnelTask = $null -ne (Get-ScheduledTask -TaskName $TunnelTask -ErrorAction SilentlyContinue)
    if ($HasTunnelTask -and ((Test-Path -LiteralPath $TunnelFile) -or (Test-Path -LiteralPath $RelayFile))) {
        Start-ScheduledTask -TaskName $TunnelTask
        Wait-TaskRunning -Name $TunnelTask | Out-Null
        Write-Host "Started '$ServerTask' and '$TunnelTask'."
    } else {
        Write-Host "Started '$ServerTask' (local-only mode or tunnel task not installed)." -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 2
}

if ($Action -eq 'Stop') {
    Stop-ServerProcesses
    Stop-TunnelProcesses
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Write-Host 'Stopped local MCP server and relay processes.'
}

if ($Action -eq 'Start') {
    Remove-ResidualLegacyTasksIfMigrated
    Start-ScheduledTask -TaskName $ServerTask
    $HasTunnelTask = $null -ne (Get-ScheduledTask -TaskName $TunnelTask -ErrorAction SilentlyContinue)
    if ($HasTunnelTask -and ((Test-Path -LiteralPath $TunnelFile) -or (Test-Path -LiteralPath $RelayFile))) {
        Start-ScheduledTask -TaskName $TunnelTask
        Write-Host "Started '$ServerTask' and '$TunnelTask'."
    } else {
        Write-Host "Started '$ServerTask'."
    }
}

if ($Action -eq 'Status') {
    foreach ($Name in @($ServerTask, $TunnelTask)) {
        $Task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if ($Task) {
            $Info = $Task | Get-ScheduledTaskInfo
            Write-Host "$Name : $($Task.State) | last result $($Info.LastTaskResult)"
        } else {
            Write-Host "$Name : not installed"
        }
    }
    foreach ($LegacyName in ($LegacyServerTasks + $LegacyTunnelTasks)) {
        $LegacyTask = Get-ScheduledTask -TaskName $LegacyName -ErrorAction SilentlyContinue
        if ($LegacyTask) {
            Write-Host "$LegacyName (legacy) : $($LegacyTask.State)" -ForegroundColor Yellow
        }
    }
    $Py = Get-PythonExe
    $CtlArgs = @('-X', 'utf8', $HarnessCtl, 'status')
    & $Py @CtlArgs
    if ($Reveal) {
        & $Py -X utf8 $HarnessCtl show-url --reveal
    }
}
