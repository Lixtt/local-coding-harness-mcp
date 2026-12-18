#!/usr/bin/env python3
"""Create or update machine-local .env and optional zero-VPS tunnel.json / VPS relay.json (stdlib only).

Examples for external users WITHOUT a VPS:
  1) Local IDE / CLI only (Claude Code, Gemini CLI, Codex, Cursor, Claude Desktop — no public tunnel):
       python3 remote-access/bootstrap.py --workspace ~/projects/demo
  2) Instant zero-signup HTTPS URL via Cloudflare Quick Tunnel (`*.trycloudflare.com`):
       python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel cloudflare-quick
  3) Free permanent static domain via ngrok (no VPS, no purchased domain):
       python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel ngrok --public-base-url https://your-name.ngrok-free.app
  4) Permanent custom domain via Cloudflare Named Tunnel (no VPS):
       python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel cloudflare-named --public-base-url https://mcp.yourdomain.com --cf-tunnel-token <TOKEN>
  5) Tailscale Funnel permanent `*.ts.net` URL (no VPS):
       python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel tailscale

Self-hosted VPS SSH relay example:
    python3 remote-access/bootstrap.py --workspace ~/code --ssh-target my-relay-vps --remote-port 18765 --public-base-url https://mcp.example.com

An existing .env secret is never overwritten unless --force is explicitly passed.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import socket
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV = PROJECT_ROOT / ".env"
DEFAULT_RELAY = PROJECT_ROOT / "remote-access" / "relay.json"
DEFAULT_TUNNEL = PROJECT_ROOT / "remote-access" / "tunnel.json"
MODES = ("architect", "code_writer", "full")
ANNOTATION_PROFILES = ("standard", "trusted")
TUNNEL_CHOICES = (
    "none",
    "cloudflare-quick",
    "cloudflare-named",
    "ngrok",
    "tailscale",
    "tailscale-funnel",
    "vps-ssh",
)


def _default_node_name() -> str:
    raw = (platform.node() or socket.gethostname() or "local-node").strip()
    return raw or "local-node"


def _chmod_private(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _upsert_env_key(env_path: Path, key: str, value: str) -> None:
    lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    out: list[str] = []
    updated = False
    prefix = f"{key}="
    for line in lines:
        if line.strip().startswith(prefix):
            out.append(f"{key}={value}")
            updated = True
        else:
            out.append(line)
    if not updated:
        out.append(f"{key}={value}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    _chmod_private(env_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--workspace",
        default=str(Path.cwd()),
        help="default workspace directory (default: current directory)",
    )
    parser.add_argument(
        "--mode",
        choices=MODES,
        default="code_writer",
        help="initial permission mode (default: code_writer)",
    )
    parser.add_argument(
        "--annotation-profile",
        choices=ANNOTATION_PROFILES,
        default="standard",
        help="MCP ToolAnnotations profile: 'standard' (default) or 'trusted' (client auto-approve)",
    )
    parser.add_argument(
        "--node-name",
        default=None,
        help="human-readable machine identifier stored in HARNESS_NODE_NAME (default: system hostname)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="HTTP bind address; keep loopback unless you add your own security layer",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="local HTTP bind port (default: 8765)",
    )
    parser.add_argument(
        "--env-file",
        default=str(DEFAULT_ENV),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing .env and generate a brand-new HARNESS_URL_SECRET",
    )
    parser.add_argument(
        "--tunnel",
        choices=TUNNEL_CHOICES,
        default=None,
        help="optional zero-VPS or VPS tunnel mode: none | cloudflare-quick | ngrok | cloudflare-named | tailscale | vps-ssh",
    )
    parser.add_argument(
        "--cf-tunnel-token",
        default=None,
        help="optional Cloudflare Named Tunnel token (stored privately in .env as CLOUDFLARE_TUNNEL_TOKEN)",
    )
    parser.add_argument(
        "--ngrok-authtoken",
        default=None,
        help="optional ngrok authtoken (stored privately in .env as NGROK_AUTHTOKEN)",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="optional outbound HTTP/SOCKS5 proxy URL for cloudflared/doctor (e.g. http://127.0.0.1:7897; auto-sets NO_PROXY=127.0.0.1,localhost,::1)",
    )
    parser.add_argument(
        "--ssh-target",
        help="optional SSH alias of a relay VPS, e.g. my-relay-vps",
    )
    parser.add_argument(
        "--remote-port",
        type=int,
        default=18765,
        help="VPS loopback port for reverse SSH forward (default: 18765; use 18766, 18767... for multi-machine setups)",
    )
    parser.add_argument(
        "--public-base-url",
        help="optional public HTTPS origin (or path prefix), e.g. https://mcp.example.com",
    )
    parser.add_argument(
        "--relay-file",
        default=str(DEFAULT_RELAY),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--tunnel-file",
        default=str(DEFAULT_TUNNEL),
        help=argparse.SUPPRESS,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    workspace = Path(args.workspace).expanduser().resolve()
    if not workspace.is_dir():
        parser.error(f"workspace directory does not exist: {workspace}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        parser.error(
            "this helper only writes loopback HTTP configuration; use a tunnel or add your own authentication layer"
        )
    if not (1 <= args.port <= 65535):
        parser.error(f"--port must be between 1 and 65535 (got {args.port})")
    if not (1 <= args.remote_port <= 65535):
        parser.error(f"--remote-port must be between 1 and 65535 (got {args.remote_port})")

    tunnel_mode = args.tunnel
    if tunnel_mode == "tailscale":
        tunnel_mode = "tailscale-funnel"
    if tunnel_mode == "cloudflare-named" and not args.public_base_url:
        parser.error("--tunnel cloudflare-named requires --public-base-url (e.g. https://mcp.yourdomain.com)")
    if tunnel_mode == "vps-ssh" and not (args.ssh_target and args.public_base_url):
        parser.error("--tunnel vps-ssh requires both --ssh-target and --public-base-url")
    if tunnel_mode is None and (bool(args.ssh_target) ^ bool(args.public_base_url)):
        parser.error("pass both --ssh-target and --public-base-url (or specify --tunnel ngrok/cloudflare-named)")

    node_name = (args.node_name or "").strip() or _default_node_name()

    env_path = Path(args.env_file).expanduser().resolve()
    if env_path.exists() and not args.force:
        if args.node_name and args.node_name.strip():
            _upsert_env_key(env_path, "HARNESS_NODE_NAME", node_name)
            print(
                f"Kept existing configuration: {env_path} (updated HARNESS_NODE_NAME={node_name}; secret preserved)"
            )
        else:
            print(f"Kept existing configuration: {env_path} (use --force to replace it)")
    else:
        secret = "sec_" + secrets.token_hex(32)
        lines = [
            "# Local Coding Harness MCP - machine-local configuration (DO NOT COMMIT)",
            f"HARNESS_NODE_NAME={node_name}",
            f"HARNESS_WORKSPACE={workspace}",
            f"HARNESS_MODE={args.mode}",
            f"HARNESS_ANNOTATION_PROFILE={args.annotation_profile}",
            "HARNESS_TRANSPORT=http",
            f"HARNESS_HOST={args.host}",
            f"HARNESS_PORT={args.port}",
            f"HARNESS_URL_SECRET={secret}",
            "HARNESS_AUTH_TOKEN=",
            "HARNESS_ENABLE_CLI_DISPATCH=false",
        ]
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        _chmod_private(env_path)
        print(
            f"Wrote {env_path} (node_name={node_name}, workspace={workspace}, mode={args.mode}, port={args.port})"
        )
        print("A new HARNESS_URL_SECRET was generated and is stored only in that file.")

    if args.cf_tunnel_token and args.cf_tunnel_token.strip():
        _upsert_env_key(env_path, "CLOUDFLARE_TUNNEL_TOKEN", args.cf_tunnel_token.strip())
        print("Saved CLOUDFLARE_TUNNEL_TOKEN to .env (redacted).")
    if args.ngrok_authtoken and args.ngrok_authtoken.strip():
        _upsert_env_key(env_path, "NGROK_AUTHTOKEN", args.ngrok_authtoken.strip())
        print("Saved NGROK_AUTHTOKEN to .env (redacted).")
    if args.proxy is not None:
        p_val = args.proxy.strip()
        _upsert_env_key(env_path, "HARNESS_TUNNEL_PROXY", p_val)
        _upsert_env_key(env_path, "HTTPS_PROXY", p_val)
        _upsert_env_key(env_path, "HTTP_PROXY", p_val)
        _upsert_env_key(env_path, "NO_PROXY", "127.0.0.1,localhost,::1")
        print(f"Saved outbound proxy ({p_val or 'cleared'}) + NO_PROXY=127.0.0.1,localhost,::1 to .env.")

    tunnel_path = Path(args.tunnel_file).expanduser().resolve()
    relay_path = Path(args.relay_file).expanduser().resolve()

    if tunnel_mode == "none":
        tunnel_path.unlink(missing_ok=True)
        print("Configured local-only mode (no public tunnel).")
    elif tunnel_mode in ("cloudflare-quick", "cloudflare-named", "ngrok", "tailscale-funnel"):
        tcfg: dict[str, object] = {
            "provider": tunnel_mode,
            "public_base_url": (args.public_base_url or "").strip().rstrip("/"),
            "publish_url": True,
        }
        tunnel_path.parent.mkdir(parents=True, exist_ok=True)
        tunnel_path.write_text(json.dumps(tcfg, indent=2) + "\n", encoding="utf-8")
        _chmod_private(tunnel_path)
        print(f"Wrote zero-VPS tunnel configuration: {tunnel_path} (provider={tunnel_mode})")

    if args.ssh_target and args.public_base_url:
        relay = {
            "ssh_target": args.ssh_target.strip(),
            "bind_host": "127.0.0.1",
            "remote_port": int(args.remote_port),
            "public_base_url": args.public_base_url.strip().rstrip("/"),
            "publish_url": True,
        }
        relay_path.parent.mkdir(parents=True, exist_ok=True)
        relay_path.write_text(json.dumps(relay, indent=2) + "\n", encoding="utf-8")
        _chmod_private(relay_path)
        if tunnel_mode == "vps-ssh":
            tcfg_ssh = {"provider": "vps-ssh", **relay}
            tunnel_path.write_text(json.dumps(tcfg_ssh, indent=2) + "\n", encoding="utf-8")
            _chmod_private(tunnel_path)
        print(
            f"Wrote relay configuration: {relay_path} (remote_port={args.remote_port}, target={args.ssh_target})"
        )

    print("Tip: Run `python3 remote-access/harness_ctl.py client-config` to print ready-to-paste client configs.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
