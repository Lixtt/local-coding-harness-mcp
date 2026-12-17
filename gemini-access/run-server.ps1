# Blocking foreground runner used by the Windows Scheduled Task.
$ErrorActionPreference = 'Stop'
$RunDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $RunDir
. (Join-Path $RunDir 'load-env.ps1')

$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$ServerScript = Join-Path $ProjectRoot 'src\harness_server.py'
if (-not (Test-Path -LiteralPath $Python)) { throw "Python runtime not found: $Python" }
if (-not (Test-Path -LiteralPath $ServerScript)) { throw "Server script not found: $ServerScript" }
if (-not $env:HARNESS_URL_SECRET) { throw 'HARNESS_URL_SECRET is missing from .env' }

$LogDir = Join-Path $RunDir 'logs'
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$StdoutLog = Join-Path $LogDir 'harness.stdout.log'
$StderrLog = Join-Path $LogDir 'harness.stderr.log'

$ServerArgs = @(
    $ServerScript,
    '--workspace', $env:HARNESS_WORKSPACE,
    '--mode', $env:HARNESS_MODE,
    '--transport', 'http',
    '--host', $env:HARNESS_HOST,
    '--port', $env:HARNESS_PORT
)

$Proc = Start-Process -FilePath $Python -ArgumentList $ServerArgs `
    -WorkingDirectory $ProjectRoot `
    -RedirectStandardOutput $StdoutLog -RedirectStandardError $StderrLog `
    -WindowStyle Hidden -PassThru
$Proc.WaitForExit()
exit $Proc.ExitCode
