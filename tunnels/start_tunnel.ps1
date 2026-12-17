<#
.SYNOPSIS
  Expose Local Harness MCP over HTTPS on Native Windows via Cloudflare Tunnel or ngrok
.EXAMPLE
  .\tunnels\start_tunnel.ps1 -Provider cloudflare -Port 8765
  .\tunnels\start_tunnel.ps1 -Provider ngrok -Port 8765 -UseOAuthPolicy
#>
param(
    [ValidateSet("cloudflare", "ngrok")]
    [string]$Provider = "cloudflare",
    [int]$Port = 8765,
    [switch]$UseOAuthPolicy
)

$ErrorActionPreference = "Stop"
$PolicyFile = Join-Path $PSScriptRoot "ngrok_oauth_policy.yml"

if ($Provider -eq "cloudflare") {
    Write-Host "[Tunnel] Starting cloudflared -> http://127.0.0.1:$Port" -ForegroundColor Cyan
    & cloudflared tunnel --url "http://127.0.0.1:$Port"
} else {
    if ($UseOAuthPolicy) {
        Write-Host "[Tunnel] Starting ngrok with Google OAuth policy ($PolicyFile)..." -ForegroundColor Cyan
        & ngrok http $Port --traffic-policy-file $PolicyFile
    } else {
        Write-Host "[Tunnel] Starting ngrok -> http://127.0.0.1:$Port" -ForegroundColor Cyan
        & ngrok http $Port
    }
}
