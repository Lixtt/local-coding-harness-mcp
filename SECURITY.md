# Security Policy & Hardening Guide

## Security Model

`local-coding-harness-mcp` is a developer-hosted coding agent harness. When running in `code_writer` or `full` mode with `execute_bash` enabled, **anyone holding your machine's `HARNESS_URL_SECRET` or `HARNESS_AUTH_TOKEN` has remote command-execution capabilities under the OS account running the server**.

Built-in defense-in-depth layers include:

1. **Pure-ASGI Secret & Bearer Authentication (`HarnessSecurityMiddleware`)**: Constant-time `hmac.compare_digest` verification for Bearer tokens and unguessable 256-bit `sec_<64-hex>` URL path prefixes (`/<HARNESS_URL_SECRET>/mcp`). Unauthenticated requests to `/mcp` receive `HTTP 401 Unauthorized`.
2. **Public `/healthz` Fingerprint Minimization**: Direct loopback probes (`127.0.0.1` / `::1` with no `X-Forwarded-For`) receive diagnostic metadata (`version`, `node_name`), while proxied/public probes receive only `{"status": "ok"}`.
3. **Log & Process-List Secret Redaction**: `server_runner.py` passes secrets via environment variables (never CLI `argv`), and `SecretRedactingLogFilter` scrubs secrets from Uvicorn access and error logs.
4. **Workspace Containment, Symlink Protection & Read-Before-Edit Locks**:
   - `architect` mode strictly blocks all file mutations and terminal commands server-side (even when `HARNESS_ANNOTATION_PROFILE=trusted` is active).
   - `code_writer` mode enforces workspace containment and optional `allowed_write_subpaths`, plus SHA-256 read-before-edit locks to prevent blind overwrites.
   - `fs_manage` resolves parent symlinks without traversing final symlink/NTFS-junction targets during `delete` or `move`.

## Mandatory Operational Checklist

- **Never commit or share local secrets**: `.env`, `remote-access/tunnel.json`, `remote-access/relay.json`, `remote-access/ngrok.yml`, `remote-access/current-url.txt`, and `remote-access/keys/` are gitignored and excluded from `hatchling` wheel/sdist builds. Every user must generate their own `.env` via `python3 remote-access/bootstrap.py`.
- **Keep bind ports loopback-only**: Always bind `HARNESS_HOST=127.0.0.1` locally and `127.0.0.1:<remote_port>` on your relay VPS. Terminate TLS via Caddy (`flush_interval -1`) or ngrok/Cloudflare Tunnel.
- **Isolate high-sensitivity hosts**: Run the relay SSH tunnel under a dedicated non-`sudo` VPS user, and run `local-coding-harness-mcp` inside Docker (`docker compose up --build -d`), a VM, or a dedicated OS user if your main account holds production SSH keys or cloud credentials.
- **Rotate immediately on suspected exposure**:
  ```bash
  python3 remote-access/bootstrap.py --force --workspace /path/to/workspace
  ```
  Then restart the local service and update the connector URL in your MCP client.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability" in the repository's **Security** tab) rather than opening a public issue with exploit details.
