#!/usr/bin/env python3
"""Create or update machine-local .env and optional relay.json for Local Coding Harness MCP (stdlib only).

Run after cloning on a new machine:
    python3 remote-access/bootstrap.py --workspace /path/to/project --node-name mac-studio
or on Windows:
    .venv\\Scripts\\python.exe remote-access\\bootstrap.py --workspace D:\\Projects\\demo --node-name win-workstation

Multi-machine shared VPS relay example (Machine B using remote_port 18766):
    python3 remote-access/bootstrap.py --workspace ~/code \\
        --node-name linux-box-b \\
        --ssh-target my-relay-vps \\
        --remote-port 18766 \\
        --public-base-url https://box-b.mcp.example.com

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
MODES = ("architect", "code_writer", "full")
ANNOTATION_PROFILES = ("standard", "trusted")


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

    if args.ssh_target and args.public_base_url:
        relay_path = Path(args.relay_file).expanduser().resolve()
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
        print(
            f"Wrote relay configuration: {relay_path} (remote_port={args.remote_port}, target={args.ssh_target})"
        )
    elif args.ssh_target or args.public_base_url:
        parser.error("pass both --ssh-target and --public-base-url to write relay.json")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
