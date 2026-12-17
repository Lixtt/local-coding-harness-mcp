#!/usr/bin/env python3
"""Create a machine-local .env for the Coding Harness MCP (stdlib only).

Run after cloning on a new machine:
    python gemini-access/bootstrap.py --workspace /path/to/project
or on Windows:
    .venv\\Scripts\\python.exe gemini-access/bootstrap.py --workspace D:\\Projects\\demo

An existing .env is never overwritten unless --force is explicitly passed.
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV = PROJECT_ROOT / ".env"
DEFAULT_RELAY = PROJECT_ROOT / "gemini-access" / "relay.json"
MODES = ("architect", "code_writer", "full")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", default=str(Path.cwd()), help="default workspace directory (default: current directory)")
    parser.add_argument("--mode", choices=MODES, default="code_writer", help="initial permission mode")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address; keep loopback unless you add your own security layer")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port")
    parser.add_argument("--env-file", default=str(DEFAULT_ENV), help=argparse.SUPPRESS)
    parser.add_argument("--force", action="store_true", help="replace an existing .env and generate a new secret")
    parser.add_argument("--ssh-target", help="optional SSH alias of a relay VPS, e.g. my-relay-vps")
    parser.add_argument("--public-base-url", help="optional public HTTPS origin, e.g. https://mcp.example.com")
    parser.add_argument("--relay-file", default=str(DEFAULT_RELAY), help=argparse.SUPPRESS)
    args = parser.parse_args()

    workspace = Path(args.workspace).expanduser().resolve()
    if not workspace.is_dir():
        parser.error(f"workspace directory does not exist: {workspace}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        parser.error("this helper only writes loopback HTTP configuration; use a tunnel or add your own authentication layer")

    env_path = Path(args.env_file).expanduser().resolve()
    if env_path.exists() and not args.force:
        print(f"Kept existing configuration: {env_path} (use --force to replace it)")
    else:
        secret = "sec_" + secrets.token_hex(32)
        lines = [
            "# Local Coding Harness MCP - machine-local configuration (DO NOT COMMIT)",
            f"HARNESS_WORKSPACE={workspace}",
            f"HARNESS_MODE={args.mode}",
            "HARNESS_TRANSPORT=http",
            f"HARNESS_HOST={args.host}",
            f"HARNESS_PORT={args.port}",
            f"HARNESS_URL_SECRET={secret}",
            "HARNESS_ENABLE_CLI_DISPATCH=false",
        ]
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Wrote {env_path} (workspace={workspace}, mode={args.mode}, port={args.port})")
        print("A new HARNESS_URL_SECRET was generated and is stored only in that file.")

    if args.ssh_target and args.public_base_url:
        relay_path = Path(args.relay_file).expanduser().resolve()
        relay = {
            "ssh_target": args.ssh_target,
            "bind_host": "127.0.0.1",
            "remote_port": 18765,
            "public_base_url": args.public_base_url.rstrip("/"),
            "publish_url": True,
        }
        relay_path.parent.mkdir(parents=True, exist_ok=True)
        relay_path.write_text(json.dumps(relay, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote relay configuration: {relay_path}")
    elif args.ssh_target or args.public_base_url:
        parser.error("pass both --ssh-target and --public-base-url to write relay.json")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
