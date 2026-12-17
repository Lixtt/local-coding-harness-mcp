# Blocking runner used by the Windows Scheduled Task.
# Preferred: authenticated ngrok agent (stable domain), driven by the cross-platform
# Python runner ngrok_runner.py whenever gemini-access\ngrok.yml exists.
# Fallback: anonymous localhost.run free tier over OpenSSH (temporary only).
$ErrorActionPreference = 'Stop'
$RunDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $RunDir
. (Join-Path $RunDir 'load-env.ps1')

$NgrokRunner = Join-Path $RunDir 'ngrok_runner.py'
$NgrokConfig = Join-Path $RunDir 'ngrok.yml'
$PythonExe = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if ((Test-Path -LiteralPath $NgrokConfig) -and (Test-Path -LiteralPath $NgrokRunner) -and (Test-Path -LiteralPath $PythonExe)) {
    & $PythonExe -X utf8 $NgrokRunner
    exit $LASTEXITCODE
}

$SshExe = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$KeyFile = Join-Path $RunDir 'keys\localhostrun_ed25519'
$Port = $env:HARNESS_PORT
# The secret is a credential rather than a path, so validate prerequisites explicitly.
if (-not (Test-Path -LiteralPath $SshExe)) { throw "OpenSSH client not found: $SshExe" }
if (-not (Test-Path -LiteralPath $KeyFile)) { throw "Tunnel SSH key not found: $KeyFile" }
if (-not $env:HARNESS_URL_SECRET) { throw 'HARNESS_URL_SECRET is missing from .env' }

$LogDir = Join-Path $RunDir 'logs'
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$StdoutLog = Join-Path $LogDir 'tunnel.stdout.log'
$StderrLog = Join-Path $LogDir 'tunnel.stderr.log'
$UrlFile = Join-Path $RunDir 'current-url.txt'
$KnownHosts = Join-Path $RunDir 'keys\localhostrun_known_hosts'
$Secret = $env:HARNESS_URL_SECRET.Trim().Trim('/')

while ($true) {
    Remove-Item -LiteralPath $UrlFile -Force -ErrorAction SilentlyContinue
    $SshArgs = "-i `"$KeyFile`" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes " +
        "-o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o ConnectTimeout=15 " +
        "-o UserKnownHostsFile=`"$KnownHosts`" -R 80:127.0.0.1:$Port nokey@localhost.run -- --output json"
    $Proc = Start-Process -FilePath $SshExe -ArgumentList $SshArgs `
        -RedirectStandardOutput $StdoutLog -RedirectStandardError $StderrLog `
        -WindowStyle Hidden -PassThru

    $LastHost = $null
    while (-not $Proc.HasExited) {
        if (Test-Path -LiteralPath $StdoutLog) {
            try {
                # ssh's redirected stdout is held open; allow shared reads.
                $Stream = [IO.File]::Open($StdoutLog, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                try {
                    $Reader = [IO.StreamReader]::new($Stream, [Text.Encoding]::UTF8)
                    try { $Text = $Reader.ReadToEnd() } finally { $Reader.Dispose() }
                } finally {
                    $Stream.Dispose()
                }
                $Matches = [regex]::Matches($Text, '"address"\s*:\s*"([a-z0-9.-]+\.lhr\.life)"')
                if ($Matches.Count -gt 0) {
                    $HostName = $Matches[$Matches.Count - 1].Groups[1].Value
                    if ($HostName -ne $LastHost) {
                        $LastHost = $HostName
                        $ConnectorUrl = "https://$HostName/$Secret/mcp"
                        [IO.File]::WriteAllText($UrlFile, $ConnectorUrl + "`n", [Text.UTF8Encoding]::new($false))
                    }
                }
            } catch {
                # The log can be briefly locked while ssh writes; retry on the next tick.
            }
        }
        Start-Sleep -Milliseconds 500
    }
    # localhost.run rotates free hostnames and may drop long-lived sessions.
    # Always reconnect; the scheduled task is meant to remain Running.
    Start-Sleep -Seconds 5
}
