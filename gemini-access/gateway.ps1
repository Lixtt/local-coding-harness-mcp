param(
    [ValidateSet('Status', 'Start', 'Stop', 'Restart', 'RestartServer', 'RestartTunnel', 'Configure', 'ShowUrl')]
    [string]$Action = 'Status',
    [string]$Workspace,
    [ValidateSet('', 'architect', 'code_writer', 'full')]
    [string]$Mode = ''
)

$ErrorActionPreference = 'Stop'
$ServerTask = 'LocalCodingHarnessGeminiServer'
$TunnelTask = 'LocalCodingHarnessGeminiVpsRelay'
$LegacyTunnelTask = 'LocalCodingHarnessGeminiTunnel'
$UrlFile = Join-Path $PSScriptRoot 'current-url.txt'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $ProjectRoot '.env'

if ($Action -eq 'Configure') {
    if (-not $Workspace -and -not $Mode) {
        throw 'Provide -Workspace and/or -Mode when using -Action Configure.'
    }
    if ($Workspace) {
        if (-not (Test-Path -LiteralPath $Workspace -PathType Container)) {
            throw "Workspace directory does not exist: $Workspace"
        }
        $Workspace = (Resolve-Path -LiteralPath $Workspace).Path
    }
    $Lines = [System.Collections.Generic.List[string]]::new()
    $UpdatedWs = $false
    $UpdatedMode = $false
    foreach ($Line in (Get-Content -LiteralPath $EnvFile -Encoding UTF8)) {
        if ($Workspace -and $Line -match '^HARNESS_WORKSPACE=') {
            $Lines.Add("HARNESS_WORKSPACE=$Workspace")
            $UpdatedWs = $true
        } elseif ($Mode -and $Line -match '^HARNESS_MODE=') {
            $Lines.Add("HARNESS_MODE=$Mode")
            $UpdatedMode = $true
        } else {
            $Lines.Add($Line)
        }
    }
    if ($Workspace -and -not $UpdatedWs) { $Lines.Add("HARNESS_WORKSPACE=$Workspace") }
    if ($Mode -and -not $UpdatedMode) { $Lines.Add("HARNESS_MODE=$Mode") }
    [IO.File]::WriteAllText($EnvFile, ($Lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    Write-Host "Updated .env (Workspace=$(if ($Workspace) { $Workspace } else { 'unchanged' }), Mode=$(if ($Mode) { $Mode } else { 'unchanged' }))."
    $Action = 'RestartServer'
}

if ($Action -eq 'RestartServer') {
    Stop-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object {
        $_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -like '*local-coding-harness-mcp*' -and (
            $_.CommandLine -like '*harness_server.py*' -or $_.CommandLine -like '*server_runner.py*'
        )
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
    Start-ScheduledTask -TaskName $ServerTask
    Write-Host 'Restarted local MCP server task (tunnel left running).'
}

if ($Action -eq 'RestartTunnel') {
    Stop-ScheduledTask -TaskName $TunnelTask -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -like '*local-coding-harness-mcp*' -and $_.CommandLine -like '*relay_runner.py*') -or
        ($_.Name -eq 'ssh.exe' -and $_.CommandLine -like '*127.0.0.1:18765:127.0.0.1:8765*')
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName $TunnelTask
    Write-Host 'Restarted VPS relay task (local MCP server left running).'
}

if ($Action -eq 'Restart') {
    Stop-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue
    Stop-ScheduledTask -TaskName $TunnelTask -ErrorAction SilentlyContinue
    Stop-ScheduledTask -TaskName $LegacyTunnelTask -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -like '*local-coding-harness-mcp*' -and (
            $_.CommandLine -like '*harness_server.py*' -or
            $_.CommandLine -like '*server_runner.py*' -or
            $_.CommandLine -like '*relay_runner.py*' -or
            $_.CommandLine -like '*ngrok_runner.py*'
        )) -or
        ($_.Name -eq 'ssh.exe' -and $_.CommandLine -like '*127.0.0.1:18765:127.0.0.1:8765*') -or
        $_.Name -eq 'ngrok.exe'
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName $ServerTask
    Start-ScheduledTask -TaskName $TunnelTask
    Write-Host 'Started local MCP server and VPS relay tasks.'
}

if ($Action -eq 'Stop') {
    foreach ($Name in @($ServerTask, $TunnelTask, $LegacyTunnelTask)) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    }
    Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -like '*local-coding-harness-mcp*' -and (
            $_.CommandLine -like '*harness_server.py*' -or
            $_.CommandLine -like '*server_runner.py*' -or
            $_.CommandLine -like '*relay_runner.py*' -or
            $_.CommandLine -like '*ngrok_runner.py*'
        )) -or
        ($_.Name -eq 'ssh.exe' -and $_.CommandLine -like '*127.0.0.1:18765:127.0.0.1:8765*') -or
        $_.Name -eq 'ngrok.exe'
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    Write-Host 'Stopped local MCP server and relay tasks.'
}

if ($Action -eq 'Start') {
    Start-ScheduledTask -TaskName $ServerTask
    Start-ScheduledTask -TaskName $TunnelTask
    Write-Host 'Started local MCP server and VPS relay tasks.'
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
    $LegacyTask = Get-ScheduledTask -TaskName $LegacyTunnelTask -ErrorAction SilentlyContinue
    if ($LegacyTask) {
        Write-Host "$LegacyTunnelTask (legacy ngrok fallback) : $($LegacyTask.State)"
    }
    try {
        $Health = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/healthz' -TimeoutSec 3
        Write-Host "Local server : $($Health.status)"
    } catch {
        Write-Host 'Local server : unavailable'
    }
}

if (Test-Path -LiteralPath $UrlFile) {
    $ConnectorUrl = (Get-Content -LiteralPath $UrlFile -Raw).Trim()
    if ($ConnectorUrl) {
        Write-Host "Connector URL: $ConnectorUrl"
    } else {
        Write-Host 'Connector URL: waiting for the tunnel...'
    }
} else {
    Write-Host 'Connector URL: unavailable'
}
