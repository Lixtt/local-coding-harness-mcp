#!/usr/bin/env python3
"""Zero-SSH, Pure-Stdlib Multi-Node HTTPS/WSS Reverse Relay Server for Local Coding Harness MCP.

Designed to run on a VPS bound strictly to loopback (`127.0.0.1:18760`) behind Caddy HTTPS TLS
under an unprivileged system user (`harness-relay`, no shell, no sudo, no home access):
  - Dev machines NEVER need SSH keys, port 22 access, or OS accounts on the VPS.
  - Each machine receives a scoped, revocable per-node token stored ONLY as a SHA-256 hash in
    `tokens.json` (mode `0600`), reloaded automatically on change with zero restart.
  - Each machine can ONLY serve traffic under `/n/<node_slug>/*`; reconnecting after sleep
    atomically replaces any stale socket in 0 seconds (no zombie `sshd` port locks ever).
  - Full-duplex multiplexed HTTP/1.1 & SSE (`text/event-stream`) streaming with zero buffering.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
import urllib.parse
import uuid
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))


def _compute_startup_relay_fingerprint() -> str:
    try:
        srv = Path(__file__).read_bytes()
        proto = (RUN_DIR / "ws_relay_proto.py").read_bytes()
        return hashlib.sha256(srv + b"\x00" + proto).hexdigest()[:16]
    except OSError:
        return ""


_RELAY_START_FINGERPRINT = _compute_startup_relay_fingerprint()
_RELAY_START_TIME = time.time()

from ws_relay_proto import (  # noqa: E402
    BIN_KIND_REQ_BODY,
    BIN_KIND_RES_CHUNK,
    MAX_HTTP_HEADER_BYTES,
    OP_BINARY,
    OP_TEXT,
    AsyncWebSocket,
    ProtocolError,
    decode_binary_chunk,
    encode_binary_chunk,
    filter_forward_headers,
    get_header,
    iter_http_body_chunks,
    read_http_head,
    write_http_chunk,
    write_http_chunk_end,
    ws_accept_key,
)

NODE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_SECRET_PATH_RE = re.compile(r"/[A-Za-z0-9_-]{16,}/mcp\b")
_LOOPBACK_ADDRS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}

MAX_CONCURRENT_STREAMS_PER_NODE = 64
MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024
DEFAULT_RESPONSE_START_TIMEOUT_SEC = 120.0
DEFAULT_WS_IDLE_TIMEOUT_SEC = 75.0
DEFAULT_HEALTH_PING_TIMEOUT_SEC = 2.5


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_path(path: str) -> str:
    return _SECRET_PATH_RE.sub("/<secret>/mcp", path)


def sha256_hex(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def is_direct_loopback(peer_ip: str, headers: list[tuple[str, str]]) -> bool:
    if peer_ip.lower() not in _LOOPBACK_ADDRS:
        return False
    for hdr in ("x-forwarded-for", "x-real-ip", "cf-connecting-ip", "forwarded", "x-forwarded-host"):
        val = get_header(headers, hdr)
        if val and val.strip():
            return False
    return True


class TokenRegistry:
    """Auto-reloading per-node SHA-256 token registry (`tokens.json`)."""

    def __init__(self, tokens_file: Path) -> None:
        self.tokens_file = tokens_file
        self._mtime_ns: int = -1
        self._size: int = -1
        self._nodes: dict[str, dict[str, Any]] = {}

    def _reload_if_needed(self) -> None:
        try:
            st = self.tokens_file.stat()
        except OSError:
            self._mtime_ns = -1
            self._size = -1
            self._nodes = {}
            return
        if st.st_mtime_ns == self._mtime_ns and st.st_size == self._size:
            return
        try:
            raw = json.loads(self.tokens_file.read_text(encoding="utf-8"))
            nodes = raw.get("nodes") if isinstance(raw, dict) else {}
            if isinstance(nodes, dict):
                self._nodes = {
                    str(k).strip().lower(): v
                    for k, v in nodes.items()
                    if isinstance(v, dict)
                }
            else:
                self._nodes = {}
            self._mtime_ns = st.st_mtime_ns
            self._size = st.st_size
        except (OSError, ValueError):
            pass

    def verify(self, node_slug: str, raw_token: str) -> bool:
        self._reload_if_needed()
        slug = node_slug.strip().lower()
        if not NODE_SLUG_RE.match(slug) or not raw_token:
            return False
        rec = self._nodes.get(slug)
        if not rec or rec.get("enabled", True) is False:
            return False
        expected = str(rec.get("token_sha256") or "").strip().lower()
        if len(expected) != 64:
            return False
        return hmac.compare_digest(sha256_hex(raw_token), expected)

    def current_hash(self, node_slug: str) -> str | None:
        self._reload_if_needed()
        rec = self._nodes.get(node_slug.strip().lower())
        if not rec or rec.get("enabled", True) is False:
            return None
        val = str(rec.get("token_sha256") or "").strip().lower()
        return val if len(val) == 64 else None

    def list_nodes(self) -> dict[str, dict[str, Any]]:
        self._reload_if_needed()
        return {k: dict(v) for k, v in self._nodes.items()}


@dataclass
class PendingStream:
    req_id: str
    queue: asyncio.Queue[tuple[str, Any]] = field(default_factory=lambda: asyncio.Queue(maxsize=128))
    cancelled: bool = False

    def drain(self) -> None:
        """Drain queued items so any producer blocked on a full queue unblocks immediately."""
        while True:
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break


@dataclass
class NodeSession:
    node_slug: str
    token_hash: str
    ws: AsyncWebSocket
    connected_at: str
    connected_mono: float
    streams: dict[str, PendingStream] = field(default_factory=dict)
    health_waiters: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    closed: bool = False

    def fail_all_pending(self, reason: str) -> None:
        for ps in list(self.streams.values()):
            try:
                ps.queue.put_nowait(("err", (502, reason)))
            except asyncio.QueueFull:
                pass
        self.streams.clear()
        for fut in list(self.health_waiters.values()):
            if not fut.done():
                fut.set_result({"status": "offline", "error": reason})
        self.health_waiters.clear()


class VpsRelayServer:
    """Pure-stdlib asyncio HTTP/1.1 + WebSocket reverse-tunnel relay server."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 18760,
        tokens_file: Path,
        ws_idle_timeout_sec: float = DEFAULT_WS_IDLE_TIMEOUT_SEC,
        response_timeout_sec: float = DEFAULT_RESPONSE_START_TIMEOUT_SEC,
        revocation_poll_sec: float = 3.0,
        quiet: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.registry = TokenRegistry(tokens_file)
        self.ws_idle_timeout_sec = ws_idle_timeout_sec
        self.response_timeout_sec = response_timeout_sec
        self.revocation_poll_sec = revocation_poll_sec
        self.quiet = quiet
        self.nodes: dict[str, NodeSession] = {}
        self._server: asyncio.AbstractServer | None = None
        self._revoker_task: asyncio.Task[None] | None = None

    def _log(self, msg: str) -> None:
        if not self.quiet:
            print(f"[{utc_now_iso()}] [ws-relay] {msg}", flush=True)

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            limit=MAX_HTTP_HEADER_BYTES * 2,
        )
        self._revoker_task = asyncio.create_task(self._revocation_watcher())
        sock = self._server.sockets[0]
        actual_port = int(sock.getsockname()[1])
        self.port = actual_port
        self._log(
            f"Listening on {self.host}:{actual_port} (tokens={self.registry.tokens_file})"
        )
        return actual_port

    async def stop(self) -> None:
        if self._revoker_task is not None:
            self._revoker_task.cancel()
            try:
                await self._revoker_task
            except asyncio.CancelledError:
                pass
            self._revoker_task = None
        for slug, sess in list(self.nodes.items()):
            sess.closed = True
            sess.fail_all_pending("Relay server shutting down")
            try:
                await asyncio.wait_for(sess.ws.close(1001, "Server shutdown"), timeout=0.8)
            except Exception:
                pass
            self.nodes.pop(slug, None)
        if self._server is not None:
            self._server.close()
            try:
                # Python 3.12+ wait_closed() waits for all open client transports; bound it so restarts are <1s!
                await asyncio.wait_for(self._server.wait_closed(), timeout=1.0)
            except asyncio.TimeoutError:
                if hasattr(self._server, "abort_clients"):
                    try:
                        self._server.abort_clients()
                    except Exception:
                        pass
            self._server = None

    async def _revocation_watcher(self) -> None:
        """Periodically verify connected nodes' tokens remain valid; kick revoked sessions promptly."""
        while True:
            await asyncio.sleep(self.revocation_poll_sec)
            for slug, sess in list(self.nodes.items()):
                cur_hash = self.registry.current_hash(slug)
                if cur_hash is None or not hmac.compare_digest(cur_hash, sess.token_hash):
                    self._log(f"Token revoked/rotated for node '{slug}'; closing active tunnel")
                    if self.nodes.get(slug) is sess:
                        self.nodes.pop(slug, None)
                    sess.closed = True
                    sess.fail_all_pending("Node relay token revoked")
                    await sess.ws.close(4003, "Token revoked")

    @staticmethod
    async def _send_simple_response(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        payload: dict[str, Any],
    ) -> None:
        body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("latin1")
        writer.write(head + body)
        await writer.drain()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else ""
        keep_open_for_ws = False
        try:
            head = await read_http_head(reader, timeout=30.0)
            if head is None:
                return
            start_line, headers = head
            parts = start_line.split(" ", 2)
            if len(parts) < 2:
                await self._send_simple_response(writer, 400, "Bad Request", {"error": "malformed_request"})
                return
            method, raw_target = parts[0].upper(), parts[1]
            parsed_url = urllib.parse.urlsplit(raw_target)
            path = parsed_url.path or "/"

            # 1. Control-plane: WebSocket node tunnel registration (`/_relay/connect`)
            if path == "/_relay/connect":
                keep_open_for_ws = await self._handle_ws_connect(reader, writer, headers)
                return

            # 2. Control-plane: Relay healthz (`/_relay/healthz`)
            if path == "/_relay/healthz":
                resp: dict[str, Any] = {"status": "ok"}
                if is_direct_loopback(peer_ip, headers):
                    resp.update(
                        {
                            "service": "local-harness-ws-relay",
                            "connected_nodes": len(self.nodes),
                            "registered_nodes": len(self.registry.list_nodes()),
                            "code_fingerprint": _RELAY_START_FINGERPRINT,
                            "pid": os.getpid(),
                            "uptime_sec": int(time.time() - _RELAY_START_TIME),
                        }
                    )
                await self._send_simple_response(writer, 200, "OK", resp)
                return

            # 3. Control-plane: Loopback-only fleet status (`/_relay/fleet`)
            if path == "/_relay/fleet":
                if not is_direct_loopback(peer_ip, headers):
                    await self._send_simple_response(
                        writer, 403, "Forbidden", {"error": "loopback_only"}
                    )
                    return
                fleet_data = await self._collect_fleet_status()
                await self._send_simple_response(writer, 200, "OK", fleet_data)
                return

            # 4. Data-plane: Per-node HTTP/SSE forwarding (`/n/<node_slug>/...`)
            if path == "/n" or path.startswith("/n/"):
                sub = path[3:] if path.startswith("/n/") else ""
                node_slug, sep, rest = sub.partition("/")
                node_slug = node_slug.strip().lower()
                if not node_slug or not NODE_SLUG_RE.match(node_slug):
                    await self._send_simple_response(
                        writer, 404, "Not Found", {"error": "invalid_node_route"}
                    )
                    return
                fwd_path = ("/" + rest) if sep else "/"
                if parsed_url.query:
                    fwd_path = f"{fwd_path}?{parsed_url.query}"
                await self._forward_http_to_node(
                    node_slug=node_slug,
                    method=method,
                    fwd_path=fwd_path,
                    headers=headers,
                    peer_ip=peer_ip,
                    reader=reader,
                    writer=writer,
                )
                return

            await self._send_simple_response(writer, 404, "Not Found", {"error": "not_found"})
        except ProtocolError as exc:
            try:
                await self._send_simple_response(writer, 400, "Bad Request", {"error": str(exc)})
            except Exception:
                pass
        except (ConnectionError, asyncio.TimeoutError, OSError):
            pass
        except Exception as exc:
            self._log(f"Unexpected handler error: {type(exc).__name__}: {exc}")
            try:
                await self._send_simple_response(
                    writer, 500, "Internal Server Error", {"error": "internal_relay_error"}
                )
            except Exception:
                pass
        finally:
            if not keep_open_for_ws:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _handle_ws_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: list[tuple[str, str]],
    ) -> bool:
        upgrade = (get_header(headers, "upgrade") or "").lower()
        ws_key = (get_header(headers, "sec-websocket-key") or "").strip()
        if upgrade != "websocket" or not ws_key:
            await self._send_simple_response(
                writer, 426, "Upgrade Required", {"error": "websocket_upgrade_required"}
            )
            return False

        node_slug = (get_header(headers, "x-harness-node") or "").strip().lower()
        auth_hdr = (get_header(headers, "authorization") or "").strip()
        raw_token = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        if not self.registry.verify(node_slug, raw_token):
            self._log(f"Rejected unauthorized relay connect for node={node_slug!r}")
            await self._send_simple_response(
                writer, 401, "Unauthorized", {"error": "invalid_relay_token"}
            )
            return False

        accept = ws_accept_key(ws_key)
        resp_head = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "\r\n"
        ).encode("latin1")
        writer.write(resp_head)
        await writer.drain()

        ws = AsyncWebSocket(reader, writer, is_client=False)
        session = NodeSession(
            node_slug=node_slug,
            token_hash=sha256_hex(raw_token),
            ws=ws,
            connected_at=utc_now_iso(),
            connected_mono=time.monotonic(),
        )

        # Atomic 0-second takeover of any stale previous connection for this node_slug!
        prev = self.nodes.get(node_slug)
        self.nodes[node_slug] = session
        if prev is not None:
            prev.closed = True
            prev.fail_all_pending("Replaced by newer reconnect from same node")
            asyncio.create_task(prev.ws.close(1000, "Replaced by newer connection"))
            self._log(f"Node '{node_slug}' reconnected (replaced previous tunnel immediately)")
        else:
            self._log(f"Node '{node_slug}' connected (route=/n/{node_slug})")

        asyncio.create_task(self._node_read_loop(session))
        return True

    async def _enqueue_stream_event(
        self,
        session: NodeSession,
        ps: PendingStream,
        item: tuple[str, Any],
    ) -> None:
        """Enqueue a response event without ever letting one stalled HTTP client deadlock the WS loop."""
        if ps.cancelled:
            return
        try:
            ps.queue.put_nowait(item)
            return
        except asyncio.QueueFull:
            pass
        try:
            await asyncio.wait_for(ps.queue.put(item), timeout=15.0)
        except asyncio.TimeoutError:
            ps.cancelled = True
            session.streams.pop(ps.req_id, None)
            ps.drain()
            try:
                ps.queue.put_nowait(("err", (504, "Downstream client stalled reading stream")))
            except asyncio.QueueFull:
                pass
            if not session.closed:
                try:
                    await session.ws.send_json({"t": "req_cancel", "id": ps.req_id})
                except Exception:
                    pass

    async def _node_read_loop(self, session: NodeSession) -> None:
        try:
            while not session.closed:
                try:
                    msg = await session.ws.recv_message(timeout=self.ws_idle_timeout_sec)
                except asyncio.TimeoutError:
                    self._log(f"Node '{session.node_slug}' timed out after {self.ws_idle_timeout_sec}s idle")
                    break
                if msg is None:
                    break
                opcode, payload = msg
                if opcode == OP_TEXT:
                    try:
                        evt = json.loads(payload.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        continue
                    etype = evt.get("t")
                    rid = str(evt.get("id") or "")
                    if etype == "health_pong":
                        fut = session.health_waiters.pop(rid, None)
                        if fut is not None and not fut.done():
                            fut.set_result(evt.get("health") or {})
                        continue
                    ps = session.streams.get(rid)
                    if ps is None:
                        continue
                    if etype == "res_start":
                        await self._enqueue_stream_event(
                            session,
                            ps,
                            (
                                "start",
                                (
                                    int(evt.get("status", 200)),
                                    str(evt.get("reason", "OK")),
                                    evt.get("headers") or [],
                                ),
                            ),
                        )
                    elif etype == "res_end":
                        await self._enqueue_stream_event(session, ps, ("end", None))
                    elif etype == "res_err":
                        await self._enqueue_stream_event(
                            session,
                            ps,
                            ("err", (int(evt.get("status", 502)), str(evt.get("message", "Bad Gateway")))),
                        )
                elif opcode == OP_BINARY:
                    try:
                        kind, rid, data = decode_binary_chunk(payload)
                    except ProtocolError:
                        continue
                    if kind == BIN_KIND_RES_CHUNK:
                        ps = session.streams.get(rid)
                        if ps is not None:
                            await self._enqueue_stream_event(session, ps, ("chunk", data))
        except Exception as exc:
            self._log(f"Node '{session.node_slug}' loop ended: {type(exc).__name__}: {exc}")
        finally:
            session.closed = True
            if self.nodes.get(session.node_slug) is session:
                self.nodes.pop(session.node_slug, None)
                self._log(f"Node '{session.node_slug}' disconnected")
            session.fail_all_pending("Node tunnel disconnected")
            await session.ws.close()

    async def _collect_fleet_status(self) -> dict[str, Any]:
        reg = self.registry.list_nodes()
        all_slugs = sorted(set(reg.keys()) | set(self.nodes.keys()))
        entries: list[dict[str, Any]] = []

        async def _probe_one(slug: str) -> dict[str, Any]:
            meta = reg.get(slug) or {}
            sess = self.nodes.get(slug)
            if sess is None or sess.closed:
                return {
                    "node_slug": slug,
                    "route": f"/n/{slug}",
                    "online": False,
                    "enabled": bool(meta.get("enabled", True)),
                    "created_at": meta.get("created_at"),
                }
            health: dict[str, Any] = {}
            rid = uuid.uuid4().hex[:16]
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[dict[str, Any]] = loop.create_future()
            sess.health_waiters[rid] = fut
            try:
                await sess.ws.send_json({"t": "health_ping", "id": rid})
                health = await asyncio.wait_for(fut, timeout=DEFAULT_HEALTH_PING_TIMEOUT_SEC)
            except Exception:
                sess.health_waiters.pop(rid, None)
                health = {}
            return {
                "node_slug": slug,
                "route": f"/n/{slug}",
                "online": True,
                "enabled": bool(meta.get("enabled", True)),
                "created_at": meta.get("created_at"),
                "connected_at": sess.connected_at,
                "node_name": health.get("node_name") or slug,
                "platform": health.get("platform") or "?",
                "version": health.get("version") or "?",
                "commit": health.get("commit"),
                "code_fingerprint": health.get("code_fingerprint"),
            }

        if all_slugs:
            entries = list(await asyncio.gather(*(_probe_one(s) for s in all_slugs)))
        return {"service": "local-harness-ws-relay", "nodes": entries}

    async def _forward_http_to_node(
        self,
        *,
        node_slug: str,
        method: str,
        fwd_path: str,
        headers: list[tuple[str, str]],
        peer_ip: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        sess = self.nodes.get(node_slug)
        if sess is None or sess.closed:
            await self._send_simple_response(
                writer,
                503,
                "Service Unavailable",
                {"error": "node_offline", "node": node_slug},
            )
            return
        if len(sess.streams) >= MAX_CONCURRENT_STREAMS_PER_NODE:
            await self._send_simple_response(
                writer,
                429,
                "Too Many Requests",
                {"error": "too_many_concurrent_streams", "node": node_slug},
            )
            return

        req_id = uuid.uuid4().hex[:16]
        ps = PendingStream(req_id=req_id)
        sess.streams[req_id] = ps

        fwd_headers = filter_forward_headers(headers)
        # Preserve / inject X-Forwarded-For so downstream HarnessSecurityMiddleware knows traffic is external
        if get_header(fwd_headers, "x-forwarded-for") is None:
            fwd_headers.append(("X-Forwarded-For", peer_ip or "0.0.0.0"))
        if get_header(fwd_headers, "x-forwarded-proto") is None:
            fwd_headers.append(("X-Forwarded-Proto", "https"))

        sent_start = False
        try:
            await sess.ws.send_json(
                {
                    "t": "req_start",
                    "id": req_id,
                    "method": method,
                    "path": fwd_path,
                    "headers": [[k, v] for k, v in fwd_headers],
                }
            )
            sent_start = True

            # Stream request body (if any) in binary chunks
            async for chunk in iter_http_body_chunks(
                reader, headers, is_response=False, max_body_bytes=MAX_REQUEST_BODY_BYTES
            ):
                await sess.ws.send_binary(encode_binary_chunk(BIN_KIND_REQ_BODY, req_id, chunk))
            await sess.ws.send_json({"t": "req_end", "id": req_id})

            # Wait for response start
            kind, data = await asyncio.wait_for(ps.queue.get(), timeout=self.response_timeout_sec)
            if kind == "err":
                err_code, err_msg = data
                await self._send_simple_response(
                    writer, int(err_code), "Bad Gateway", {"error": err_msg, "node": node_slug}
                )
                return
            if kind != "start":
                await self._send_simple_response(
                    writer, 502, "Bad Gateway", {"error": "unexpected_relay_frame"}
                )
                return

            status_code, reason, raw_res_headers = data
            res_headers = filter_forward_headers([(str(k), str(v)) for k, v in raw_res_headers])
            cl_hdr = get_header(res_headers, "content-length")
            no_body = method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200)
            use_chunked = (not no_body) and (cl_hdr is None)

            out_lines = [f"HTTP/1.1 {status_code} {reason}"]
            for hk, hv in res_headers:
                out_lines.append(f"{hk}: {hv}")
            if use_chunked:
                out_lines.append("Transfer-Encoding: chunked")
            out_lines.append("Connection: close")
            writer.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin1"))
            await writer.drain()

            if no_body:
                return

            while True:
                ev_kind, ev_data = await ps.queue.get()
                if ev_kind == "chunk":
                    if use_chunked:
                        write_http_chunk(writer, ev_data)
                    else:
                        writer.write(ev_data)
                    await writer.drain()
                elif ev_kind == "end":
                    if use_chunked:
                        write_http_chunk_end(writer)
                        await writer.drain()
                    break
                elif ev_kind == "err":
                    break
        except (ConnectionError, BrokenPipeError, OSError):
            if sent_start and not sess.closed:
                try:
                    await sess.ws.send_json({"t": "req_cancel", "id": req_id})
                except Exception:
                    pass
        finally:
            ps.cancelled = True
            sess.streams.pop(req_id, None)
            ps.drain()


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-SSH Pure-Stdlib Multi-Node HTTPS/WSS Reverse Relay Server for Local Coding Harness MCP"
    )
    p.add_argument("--host", default=os.environ.get("HARNESS_RELAY_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("HARNESS_RELAY_PORT", "18760")))
    p.add_argument(
        "--tokens-file",
        default=os.environ.get("HARNESS_RELAY_TOKENS_FILE", "/etc/local-harness-relay/tokens.json"),
    )
    return p


async def _run_forever(args: argparse.Namespace) -> int:
    srv = VpsRelayServer(
        host=args.host,
        port=args.port,
        tokens_file=Path(args.tokens_file),
    )
    await srv.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
    await stop_event.wait()
    await srv.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        return asyncio.run(_run_forever(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
