#!/usr/bin/env python3
"""Zero-SSH, Pure-Stdlib HTTPS/WSS Reverse Tunnel Client for Local Coding Harness MCP.

Connects outbound to `wss://<vps-domain>/_relay/connect` over standard port 443 (with optional
HTTP `CONNECT` proxy traversal) using a scoped, revocable per-node token from `HARNESS_RELAY_TOKEN`
(strictly passed via environment variable, never CLI `argv`) — ZERO SSH keys or VPS shell access!
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import sys
import urllib.parse
from typing import Any

RUN_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = RUN_DIR.parent
if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))

from ws_relay_proto import (  # noqa: E402
    BIN_KIND_REQ_BODY,
    BIN_KIND_RES_CHUNK,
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
    ws_client_connect,
)

HEARTBEAT_INTERVAL_SEC = 15.0
WS_RECV_TIMEOUT_SEC = 55.0
LOCAL_CONNECT_TIMEOUT_SEC = 10.0

EXIT_CLEAN = 0
EXIT_TRANSIENT = 1
EXIT_AUTH_FAILED = 3
EXIT_SUPERSEDED = 4
CLOSE_CODE_TOKEN_REVOKED = 4003
CLOSE_REASON_REPLACED = "replaced by newer"
_DIRECT_PROXY_SENTINELS = frozenset({"direct", "none", "off", "false", "no"})


def _is_direct_proxy_value(val: str | None) -> bool:
    return (val or "").strip().lower() in _DIRECT_PROXY_SENTINELS


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _should_bypass_proxy(relay_url: str, no_proxy_raw: str) -> bool:
    host = (urllib.parse.urlsplit(relay_url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return True
    for entry in (no_proxy_raw or "").split(","):
        e = entry.strip().lower()
        if not e:
            continue
        if e == "*" or host == e or (e.startswith(".") and host.endswith(e)):
            return True
    return False


class WsTunnelClient:
    """Multiplexes incoming WSS relay requests to the local loopback MCP HTTP server."""

    def __init__(
        self,
        *,
        relay_url: str,
        node_slug: str,
        relay_token: str,
        local_host: str = "127.0.0.1",
        local_port: int = 8765,
        proxy_url: str | None = None,
        heartbeat_sec: float = HEARTBEAT_INTERVAL_SEC,
        recv_timeout_sec: float = WS_RECV_TIMEOUT_SEC,
    ) -> None:
        self.relay_url = relay_url
        self.node_slug = node_slug.strip().lower()
        self.relay_token = relay_token.strip()
        self.local_host = local_host
        self.local_port = local_port
        self.proxy_url = proxy_url.strip() if proxy_url else None
        self.heartbeat_sec = heartbeat_sec
        self.recv_timeout_sec = recv_timeout_sec
        self.last_close_code: int | None = None
        self.last_close_text: str = ""
        self.last_close_reason: str = ""
        self._active_reqs: dict[str, tuple[asyncio.Queue[bytes | None], asyncio.Task[None]]] = {}

    async def _probe_local_health(self) -> dict[str, Any]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.local_host, self.local_port),
                timeout=2.0,
            )
            try:
                req = (
                    f"GET /healthz HTTP/1.1\r\n"
                    f"Host: {self.local_host}:{self.local_port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin1")
                writer.write(req)
                await writer.drain()
                head = await read_http_head(reader, timeout=2.0)
                if head is None:
                    return {}
                _, hdrs = head
                chunks = [c async for c in iter_http_body_chunks(reader, hdrs, is_response=True)]
                return json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
            finally:
                writer.close()
                await writer.wait_closed()
        except Exception:
            return {}

    async def _proxy_one_request(
        self,
        ws: AsyncWebSocket,
        req_id: str,
        method: str,
        path: str,
        headers: list[tuple[str, str]],
        body_queue: asyncio.Queue[bytes | None],
    ) -> None:
        local_writer: asyncio.StreamWriter | None = None
        try:
            local_reader, local_writer = await asyncio.wait_for(
                asyncio.open_connection(self.local_host, self.local_port),
                timeout=LOCAL_CONNECT_TIMEOUT_SEC,
            )
            fwd_hdrs = [
                (k, v)
                for k, v in filter_forward_headers(headers)
                if k.lower() != "host"
            ]
            cl_val = get_header(fwd_hdrs, "content-length")
            has_body = method not in ("GET", "HEAD", "OPTIONS", "DELETE") or cl_val is not None
            use_req_chunked = has_body and (cl_val is None)

            req_lines = [
                f"{method} {path} HTTP/1.1",
                f"Host: {self.local_host}:{self.local_port}",
            ]
            for hk, hv in fwd_hdrs:
                req_lines.append(f"{hk}: {hv}")
            if use_req_chunked:
                req_lines.append("Transfer-Encoding: chunked")
            req_lines.append("Connection: close")
            local_writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin1"))
            await local_writer.drain()

            async def _pump_request_body() -> None:
                assert local_writer is not None
                while True:
                    chunk = await body_queue.get()
                    if chunk is None:
                        if use_req_chunked:
                            write_http_chunk_end(local_writer)
                            await local_writer.drain()
                        return
                    if use_req_chunked:
                        write_http_chunk(local_writer, chunk)
                    else:
                        local_writer.write(chunk)
                    await local_writer.drain()

            pump_task = asyncio.create_task(_pump_request_body())
            try:
                resp_head = await read_http_head(local_reader, timeout=None)
                if resp_head is None:
                    await ws.send_json(
                        {"t": "res_err", "id": req_id, "status": 502, "message": "Local MCP server closed connection"}
                    )
                    return
                status_line, resp_headers = resp_head
                sparts = status_line.split(" ", 2)
                status_code = int(sparts[1]) if len(sparts) >= 2 and sparts[1].isdigit() else 502
                reason = sparts[2] if len(sparts) >= 3 else "OK"
                clean_resp_hdrs = filter_forward_headers(resp_headers)

                await ws.send_json(
                    {
                        "t": "res_start",
                        "id": req_id,
                        "status": status_code,
                        "reason": reason,
                        "headers": [[k, v] for k, v in clean_resp_hdrs],
                    }
                )

                no_body = method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200)
                if not no_body:
                    async for out_chunk in iter_http_body_chunks(
                        local_reader, resp_headers, is_response=True
                    ):
                        await ws.send_binary(encode_binary_chunk(BIN_KIND_RES_CHUNK, req_id, out_chunk))
                await ws.send_json({"t": "res_end", "id": req_id})
            finally:
                if not pump_task.done():
                    pump_task.cancel()
                    try:
                        await pump_task
                    except asyncio.CancelledError:
                        pass
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            try:
                await ws.send_json(
                    {
                        "t": "res_err",
                        "id": req_id,
                        "status": 502,
                        "message": f"Local MCP server unreachable ({type(exc).__name__}: {exc})",
                    }
                )
            except Exception:
                pass
        finally:
            self._active_reqs.pop(req_id, None)
            while True:
                try:
                    body_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
            if local_writer is not None:
                try:
                    local_writer.close()
                    await local_writer.wait_closed()
                except Exception:
                    pass

    async def run_session(self, stop_event: asyncio.Event | None = None) -> None:
        """Connect once to the VPS relay and serve requests until disconnected or stopped."""
        no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
        eff_proxy = (
            None
            if (not self.proxy_url or _should_bypass_proxy(self.relay_url, no_proxy))
            else self.proxy_url
        )
        ws = await ws_client_connect(
            self.relay_url,
            extra_headers=[
                ("Authorization", f"Bearer {self.relay_token}"),
                ("X-Harness-Node", self.node_slug),
            ],
            proxy_url=eff_proxy,
        )
        print(f"RELAY_CONNECTED node={self.node_slug}", flush=True)

        async def _heartbeat() -> None:
            while not ws.closed:
                await asyncio.sleep(self.heartbeat_sec)
                if ws.closed:
                    return
                try:
                    await ws.send_ping(b"hb")
                except Exception as exc:
                    ws.last_close_reason = f"heartbeat_write_failed({type(exc).__name__})"
                    ws.abort()
                    return

        async def _enqueue_body(rid: str, chunk: bytes | None) -> None:
            rec = self._active_reqs.get(rid)
            if rec is None:
                return
            q, task = rec
            try:
                q.put_nowait(chunk)
                return
            except asyncio.QueueFull:
                pass
            try:
                await asyncio.wait_for(q.put(chunk), timeout=15.0)
            except asyncio.TimeoutError:
                self._active_reqs.pop(rid, None)
                task.cancel()
                while True:
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        break

        hb_task = asyncio.create_task(_heartbeat())
        stop_waiter: asyncio.Task[bool] | None = (
            asyncio.create_task(stop_event.wait()) if stop_event is not None else None
        )
        try:
            while not ws.closed:
                recv_task = asyncio.create_task(ws.recv_message(timeout=self.recv_timeout_sec))
                wait_set: set[asyncio.Task[Any]] = {recv_task}
                if stop_waiter is not None:
                    wait_set.add(stop_waiter)
                done, _ = await asyncio.wait(wait_set, return_when=asyncio.FIRST_COMPLETED)
                if stop_waiter is not None and stop_waiter in done:
                    recv_task.cancel()
                    try:
                        await recv_task
                    except (asyncio.CancelledError, Exception):
                        pass
                    break
                msg = recv_task.result()
                if msg is None:
                    self.last_close_code = ws.last_close_code
                    self.last_close_text = ws.last_close_text
                    self.last_close_reason = ws.last_close_reason or "eof"
                    print(
                        f"RELAY_DISCONNECTED node={self.node_slug} reason={self.last_close_reason}",
                        flush=True,
                    )
                    break
                opcode, payload = msg
                if opcode == OP_TEXT:
                    try:
                        evt = json.loads(payload.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        continue
                    etype = evt.get("t")
                    rid = str(evt.get("id") or "")
                    if etype == "req_start" and rid:
                        q: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=128)
                        hdrs = [(str(k), str(v)) for k, v in (evt.get("headers") or [])]
                        task = asyncio.create_task(
                            self._proxy_one_request(
                                ws,
                                rid,
                                str(evt.get("method") or "GET"),
                                str(evt.get("path") or "/"),
                                hdrs,
                                q,
                            )
                        )
                        self._active_reqs[rid] = (q, task)
                    elif etype == "req_end":
                        await _enqueue_body(rid, None)
                    elif etype == "req_cancel":
                        rec = self._active_reqs.pop(rid, None)
                        if rec is not None:
                            rec[1].cancel()
                            while True:
                                try:
                                    rec[0].get_nowait()
                                except asyncio.QueueEmpty:
                                    break
                    elif etype == "health_ping":
                        async def _reply_health(ping_id: str) -> None:
                            h = await self._probe_local_health()
                            try:
                                await ws.send_json({"t": "health_pong", "id": ping_id, "health": h})
                            except Exception:
                                pass

                        asyncio.create_task(_reply_health(rid))
                elif opcode == OP_BINARY:
                    try:
                        kind, rid, data = decode_binary_chunk(payload)
                    except ProtocolError:
                        continue
                    if kind == BIN_KIND_REQ_BODY:
                        await _enqueue_body(rid, data)
        finally:
            if not self.last_close_reason and ws.last_close_reason:
                self.last_close_reason = ws.last_close_reason
            hb_task.cancel()
            try:
                await hb_task
            except (asyncio.CancelledError, Exception):
                pass
            if stop_waiter is not None and not stop_waiter.done():
                stop_waiter.cancel()
                try:
                    await stop_waiter
                except (asyncio.CancelledError, Exception):
                    pass
            for _, (_, t) in list(self._active_reqs.items()):
                t.cancel()
            self._active_reqs.clear()
            await ws.close()


def _load_dotenv_token(env_file: Path) -> str:
    if not env_file.is_file():
        return ""
    try:
        for raw in env_file.read_text(encoding="utf-8-sig").splitlines():
            ln = raw.strip()
            if ln and not ln.startswith("#") and ln.startswith("HARNESS_RELAY_TOKEN="):
                return ln.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-SSH HTTPS/WSS Reverse Tunnel Client for Local Coding Harness MCP"
    )
    p.add_argument("--relay-url", required=True, help="VPS relay URL (e.g. wss://example.com/_relay/connect)")
    p.add_argument("--node-slug", required=True, help="Assigned node slug (e.g. win-dev)")
    p.add_argument("--local-host", default="127.0.0.1")
    p.add_argument("--local-port", type=int, default=int(os.environ.get("HARNESS_PORT", "8765")))
    p.add_argument("--proxy", default=None, help="Optional HTTP/HTTPS outbound proxy URL")
    return p


async def _main_async(args: argparse.Namespace) -> int:
    token = (os.environ.get("HARNESS_RELAY_TOKEN") or "").strip()
    if not token:
        token = _load_dotenv_token(PROJECT_ROOT / ".env")
    if not token:
        print(
            "FATAL: HARNESS_RELAY_TOKEN is missing from environment / .env.",
            file=sys.stderr,
            flush=True,
        )
        return 2

    raw_explicit_proxy = (args.proxy or os.environ.get("HARNESS_TUNNEL_PROXY") or "").strip()
    if _is_direct_proxy_value(raw_explicit_proxy):
        proxy = None
    else:
        proxy = (
            raw_explicit_proxy
            or os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
            or ""
        ).strip() or None

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass

    client = WsTunnelClient(
        relay_url=args.relay_url,
        node_slug=args.node_slug,
        relay_token=token,
        local_host=args.local_host,
        local_port=args.local_port,
        proxy_url=proxy,
    )
    try:
        await client.run_session(stop_event=stop_event)
        if stop_event.is_set():
            return EXIT_CLEAN
        if client.last_close_code == CLOSE_CODE_TOKEN_REVOKED:
            return EXIT_AUTH_FAILED
        if (
            client.last_close_code == 1000
            and CLOSE_REASON_REPLACED in (client.last_close_text or "").lower()
        ):
            return EXIT_SUPERSEDED
        return EXIT_TRANSIENT
    except Exception as exc:
        detail = str(exc) or client.last_close_reason or "handshake or recv timeout"
        print(f"RELAY_ERROR: {type(exc).__name__}: {detail}", file=sys.stderr, flush=True)
        if getattr(exc, "status_code", None) in (401, 403):
            return EXIT_AUTH_FAILED
        return EXIT_TRANSIENT


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        return asyncio.run(_main_async(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
