<#
.SYNOPSIS
  Native Windows Bridge for Open-Source `DesktopCommanderMCP` (OAuth Relay or Self-Hosted Streamable HTTP)
.EXAMPLE
  .\bridges\run_desktop_commander_http.ps1 -Mode relay
  .\bridges\run_desktop_commander_http.ps1 -Mode selfhost -Port 8767
#>
param(
    [ValidateSet("relay", "selfhost")]
    [string]$Mode = "relay",
    [int]$Port = 8767
)

$ErrorActionPreference = "Stop"

if ($Mode -eq "relay") {
    Write-Host "[DesktopCommander] Starting official OAuth remote device pairing on Windows..." -ForegroundColor Green
    & npx -y "@wonderwhy-er/desktop-commander@latest" remote
} else {
    Write-Host "[DesktopCommander] Starting self-hosted Streamable HTTP via supergateway on http://127.0.0.1:$Port/mcp" -ForegroundColor Green
    $argsList = @(
        "-y", "supergateway",
        "--stdio", "npx -y @wonderwhy-er/desktop-commander@latest",
        "--outputTransport", "streamableHttp",
        "--stateful",
        "--host", "127.0.0.1",
        "--port", "$Port",
        "--healthEndpoint", "/healthz"
    )
    if ($env:SUPERGATEWAY_API_KEY) {
        $argsList += @("--apiKey", $env:SUPERGATEWAY_API_KEY)
    }
    & npx @argsList
}
