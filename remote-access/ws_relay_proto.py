"""Pure-stdlib asyncio RFC 6455 WebSocket & HTTP/1.1 streaming primitives for the Zero-SSH VPS Relay.

Zero third-party dependencies so the exact same module runs identically on:
  - Minimal Linux VPS hosts (`vps_relay_server.py` using system Python 3.10+)
  - Windows / macOS / Linux / WSL2 developer machines (`ws_tunnel_client.py`)

Security & Streaming Guarantees:
  - Constant-time secret/token comparison (`hmac.compare_digest`).
  - Framed binary chunk multiplexing (`req_start` / `req_body` / `req_end` / `res_start` / `res_chunk` / `res_end`)
    preserving full-duplex Streamable HTTP and zero-buffering SSE (`text/event-stream`).
  - Built-in HTTP `CONNECT` proxy traversal for `wss://` clients behind corporate/local proxies.
  - Strict size limits on HTTP headers, WS frames, and request payloads.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import urllib.parse
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

BIN_KIND_REQ_BODY = 1
BIN_KIND_RES_CHUNK = 2
REQ_ID_LEN = 16

MAX_HTTP_HEADER_BYTES = 64 * 1024
MAX_WS_FRAME_BYTES = 8 * 1024 * 1024
DEFAULT_STREAM_CHUNK_BYTES = 64 * 1024

HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class ProtocolError(Exception):
    """Raised on malformed HTTP/1.1 or RFC 6455 WebSocket frames."""

    def __init__(self, message: str = "", *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def ws_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _xor_mask(data: bytes, mask_key: bytes) -> bytes:
    if not data:
        return b""
    # Fast C-speed XOR via int.from_bytes / to_bytes on large buffers
    n = len(data)
    full_mask = (mask_key * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")).to_bytes(n, "big")


def encode_binary_chunk(kind: int, req_id: str, data: bytes) -> bytes:
    rid = req_id.encode("ascii")[:REQ_ID_LEN].ljust(REQ_ID_LEN, b"0")
    return bytes([kind]) + rid + data


def decode_binary_chunk(payload: bytes) -> tuple[int, str, bytes]:
    if len(payload) < 1 + REQ_ID_LEN:
        raise ProtocolError("Truncated binary relay frame")
    kind = payload[0]
    req_id = payload[1 : 1 + REQ_ID_LEN].decode("ascii")
    return kind, req_id, payload[1 + REQ_ID_LEN :]


def tune_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Enable TCP_NODELAY and OS-level TCP keepalive probes to survive NAT/ISP idle drops."""
    try:
        sock = writer.get_extra_info("socket")
        if sock is None:
            return
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


class AsyncWebSocket:
    """Minimal, RFC 6455 compliant async WebSocket over `(StreamReader, StreamWriter)`."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        is_client: bool,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self._write_lock = asyncio.Lock()
        self.closed = False
        self.last_close_reason: str = ""
        self.last_close_code: int | None = None
        self.last_close_text: str = ""
        tune_tcp_socket(writer)

    def abort(self) -> None:
        """Immediately abort the underlying transport so blocked readers wake up without waiting for TLS close."""
        self.closed = True
        try:
            transport = getattr(self.writer, "transport", None)
            if transport is not None and hasattr(transport, "abort"):
                transport.abort()
            else:
                self.writer.close()
        except Exception:
            pass

    async def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        if self.closed:
            raise ConnectionError("WebSocket is closed")
        length = len(payload)
        if length > MAX_WS_FRAME_BYTES:
            raise ProtocolError(f"WebSocket payload {length} exceeds {MAX_WS_FRAME_BYTES} byte limit")

        first = 0x80 | (opcode & 0x0F)
        mask_bit = 0x80 if self.is_client else 0x00
        if length < 126:
            header = struct.pack("!BB", first, mask_bit | length)
        elif length < 65536:
            header = struct.pack("!BBH", first, mask_bit | 126, length)
        else:
            header = struct.pack("!BBQ", first, mask_bit | 127, length)

        if self.is_client:
            mkey = os.urandom(4)
            frame = header + mkey + _xor_mask(payload, mkey)
        else:
            frame = header + payload

        async with self._write_lock:
            if self.closed:
                raise ConnectionError("WebSocket is closed")
            self.writer.write(frame)
            await self.writer.drain()

    async def send_json(self, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        await self.send_frame(OP_TEXT, raw)

    async def send_binary(self, payload: bytes) -> None:
        await self.send_frame(OP_BINARY, payload)

    async def send_ping(self, payload: bytes = b"hb") -> None:
        await self.send_frame(OP_PING, payload)

    async def send_pong(self, payload: bytes = b"") -> None:
        await self.send_frame(OP_PONG, payload)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        try:
            body = struct.pack("!H", code) + reason.encode("utf-8")[:120]
            await asyncio.wait_for(self.send_frame(OP_CLOSE, body), timeout=0.5)
        except Exception:
            pass
        finally:
            self.closed = True
            try:
                self.writer.close()
                await asyncio.wait_for(self.writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    async def _read_single_frame(self) -> tuple[bool, int, bytes]:
        hdr = await self.reader.readexactly(2)
        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self.reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self.reader.readexactly(8))[0]
        if length > MAX_WS_FRAME_BYTES:
            raise ProtocolError(f"Incoming WS frame length {length} exceeds limit")
        mask_key = await self.reader.readexactly(4) if masked else b""
        payload = await self.reader.readexactly(length) if length else b""
        if masked:
            payload = _xor_mask(payload, mask_key)
        return fin, opcode, payload

    async def recv_message(self, timeout: float | None = None) -> tuple[int, bytes] | None:
        """Read next complete data message `(OP_TEXT|OP_BINARY, payload)`, handling PING/PONG/CLOSE.

        Returns `None` on clean EOF or CLOSE frame.
        """
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_size = 0

        while True:
            try:
                coro = self._read_single_frame()
                fin, opcode, payload = (
                    await asyncio.wait_for(coro, timeout=timeout) if timeout is not None else await coro
                )
            except asyncio.IncompleteReadError:
                if not self.last_close_reason:
                    self.last_close_reason = "eof"
                self.closed = True
                return None
            except (ConnectionError, OSError) as exc:
                if not self.last_close_reason:
                    self.last_close_reason = f"{type(exc).__name__}: {exc}"
                self.closed = True
                return None
            except asyncio.TimeoutError:
                if not self.last_close_reason:
                    self.last_close_reason = f"recv_timeout({timeout}s)"
                raise

            if opcode == OP_PING:
                try:
                    await self.send_pong(payload[:125])
                except Exception as exc:
                    self.last_close_reason = f"pong_write_failed({type(exc).__name__})"
                    self.closed = True
                    return None
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                c_code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1005
                c_txt = payload[2:].decode("utf-8", errors="replace").strip() if len(payload) > 2 else ""
                self.last_close_code = c_code
                self.last_close_text = c_txt
                self.last_close_reason = f"close_frame({c_code}{':' + c_txt if c_txt else ''})"
                await self.close()
                return None

            if opcode in (OP_TEXT, OP_BINARY):
                if fin and frag_opcode is None:
                    return opcode, payload
                frag_opcode = opcode
                frag_chunks = [payload]
                frag_size = len(payload)
            elif opcode == OP_CONT and frag_opcode is not None:
                frag_size += len(payload)
                if frag_size > MAX_WS_FRAME_BYTES:
                    raise ProtocolError("Fragmented WS message exceeds limit")
                frag_chunks.append(payload)
                if fin:
                    return frag_opcode, b"".join(frag_chunks)
            else:
                raise ProtocolError(f"Unexpected WebSocket opcode: {opcode}")


# ---------------------------------------------------------------------------
# Pure-stdlib HTTP/1.1 Head & Chunked Stream Helpers
# ---------------------------------------------------------------------------


async def read_http_head(
    reader: asyncio.StreamReader,
    *,
    max_bytes: int = MAX_HTTP_HEADER_BYTES,
    timeout: float | None = 30.0,
) -> tuple[str, list[tuple[str, str]]] | None:
    """Read an HTTP/1.1 start line and headers; returns `(start_line, [(name, value), ...])` or `None` on EOF."""
    buf = bytearray()
    while True:
        try:
            coro = reader.readuntil(b"\r\n")
            line = await asyncio.wait_for(coro, timeout=timeout) if timeout is not None else await coro
        except asyncio.IncompleteReadError:
            if not buf:
                return None
            raise ProtocolError("Truncated HTTP header block")
        except asyncio.LimitOverrunError as exc:
            raise ProtocolError("HTTP header line too long") from exc

        buf.extend(line)
        if len(buf) > max_bytes:
            raise ProtocolError("HTTP header block exceeds maximum size")
        if line == b"\r\n":
            break

    raw_lines = bytes(buf).decode("latin1").split("\r\n")
    # Strip trailing empty markers
    while raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    if not raw_lines:
        return None
    start_line = raw_lines[0]
    headers: list[tuple[str, str]] = []
    for hline in raw_lines[1:]:
        if ":" not in hline:
            continue
        name, val = hline.split(":", 1)
        headers.append((name.strip(), val.strip()))
    return start_line, headers


def get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    low = name.lower()
    for k, v in headers:
        if k.lower() == low:
            return v
    return None


def filter_forward_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Strip RFC 9110 hop-by-hop headers (plus any names listed in `Connection`)."""
    extra_hop: set[str] = set()
    for k, v in headers:
        if k.lower() == "connection":
            for tok in v.split(","):
                t = tok.strip().lower()
                if t:
                    extra_hop.add(t)
    blocked = HOP_BY_HOP_HEADERS | extra_hop
    return [(k, v) for k, v in headers if k.lower() not in blocked]


async def iter_http_body_chunks(
    reader: asyncio.StreamReader,
    headers: list[tuple[str, str]],
    *,
    is_response: bool = False,
    max_body_bytes: int | None = None,
):
    """Async generator yielding raw HTTP/1.1 body chunks for `chunked`, `Content-Length`, or EOF-delimited bodies."""
    te = (get_header(headers, "transfer-encoding") or "").lower()
    total_read = 0

    if "chunked" in te:
        while True:
            size_line = await reader.readuntil(b"\r\n")
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                chunk_len = int(size_str, 16)
            except ValueError as exc:
                raise ProtocolError(f"Invalid HTTP chunk size: {size_str!r}") from exc
            if chunk_len == 0:
                # Consume optional trailer headers until blank line
                while True:
                    trailer = await reader.readuntil(b"\r\n")
                    if trailer == b"\r\n":
                        break
                return
            rem = chunk_len
            while rem > 0:
                piece = await reader.read(min(rem, DEFAULT_STREAM_CHUNK_BYTES))
                if not piece:
                    raise ProtocolError("Unexpected EOF inside HTTP chunk")
                total_read += len(piece)
                if max_body_bytes is not None and total_read > max_body_bytes:
                    raise ProtocolError("HTTP body exceeds size limit")
                yield piece
                rem -= len(piece)
            crlf = await reader.readexactly(2)
            if crlf != b"\r\n":
                raise ProtocolError("Missing CRLF after HTTP chunk")
        return

    cl_raw = get_header(headers, "content-length")
    if cl_raw is not None:
        try:
            remaining = int(cl_raw.strip())
        except ValueError as exc:
            raise ProtocolError(f"Invalid Content-Length: {cl_raw!r}") from exc
        if remaining < 0:
            raise ProtocolError("Negative Content-Length")
        if max_body_bytes is not None and remaining > max_body_bytes:
            raise ProtocolError("HTTP body exceeds size limit")
        while remaining > 0:
            piece = await reader.read(min(remaining, DEFAULT_STREAM_CHUNK_BYTES))
            if not piece:
                raise ProtocolError("Unexpected EOF before Content-Length satisfied")
            yield piece
            remaining -= len(piece)
        return

    if is_response:
        while True:
            piece = await reader.read(DEFAULT_STREAM_CHUNK_BYTES)
            if not piece:
                return
            yield piece


def write_http_chunk(writer: asyncio.StreamWriter, data: bytes) -> None:
    if not data:
        return
    writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")


def write_http_chunk_end(writer: asyncio.StreamWriter) -> None:
    writer.write(b"0\r\n\r\n")


# ---------------------------------------------------------------------------
# Async WebSocket Client Handshake (with optional HTTP CONNECT proxy support)
# ---------------------------------------------------------------------------


def _normalize_ws_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if cleaned.startswith("https://"):
        cleaned = "wss://" + cleaned[8:]
    elif cleaned.startswith("http://"):
        cleaned = "ws://" + cleaned[7:]
    parsed = urllib.parse.urlsplit(cleaned)
    path = parsed.path or "/_relay/connect"
    if path.rstrip("/") == "/_relay":
        path = "/_relay/connect"
    elif path == "/":
        path = "/_relay/connect"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


async def ws_client_connect(
    raw_url: str,
    *,
    extra_headers: list[tuple[str, str]] | None = None,
    proxy_url: str | None = None,
    connect_timeout: float = 15.0,
) -> AsyncWebSocket:
    """Open an RFC 6455 WebSocket connection over `ws://` or `wss://` (optionally through an HTTP proxy)."""
    ws_url = _normalize_ws_url(raw_url)
    parsed = urllib.parse.urlsplit(ws_url)
    if parsed.scheme not in ("ws", "wss"):
        raise ProtocolError(f"Unsupported relay URL scheme: {parsed.scheme!r}")
    use_tls = parsed.scheme == "wss"
    target_host = parsed.hostname or ""
    if not target_host:
        raise ProtocolError(f"Missing host in relay URL: {raw_url!r}")
    target_port = parsed.port or (443 if use_tls else 80)
    host_hdr = target_host if (target_port == (443 if use_tls else 80)) else f"{target_host}:{target_port}"
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"

    ssl_ctx = ssl.create_default_context() if use_tls else None

    if proxy_url and proxy_url.strip():
        p_parsed = urllib.parse.urlsplit(proxy_url.strip())
        p_host = p_parsed.hostname or ""
        p_port = p_parsed.port or (443 if p_parsed.scheme == "https" else 8080)
        if not p_host:
            raise ProtocolError(f"Invalid proxy URL: {proxy_url!r}")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p_host, p_port),
            timeout=connect_timeout,
        )
        connect_lines = [
            f"CONNECT {target_host}:{target_port} HTTP/1.1",
            f"Host: {target_host}:{target_port}",
            "Proxy-Connection: keep-alive",
        ]
        if p_parsed.username is not None:
            creds = f"{urllib.parse.unquote(p_parsed.username)}:{urllib.parse.unquote(p_parsed.password or '')}"
            b64_creds = base64.b64encode(creds.encode("utf-8")).decode("ascii")
            connect_lines.append(f"Proxy-Authorization: Basic {b64_creds}")
        writer.write(("\r\n".join(connect_lines) + "\r\n\r\n").encode("latin1"))
        await writer.drain()
        proxy_head = await read_http_head(reader, timeout=connect_timeout)
        if proxy_head is None:
            writer.close()
            raise ProtocolError("HTTP proxy closed connection during CONNECT")
        p_status_line, _ = proxy_head
        parts = p_status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].startswith("2"):
            writer.close()
            raise ProtocolError(f"HTTP proxy CONNECT rejected: {p_status_line}")
        if use_tls:
            assert ssl_ctx is not None
            await asyncio.wait_for(
                writer.start_tls(ssl_ctx, server_hostname=target_host),
                timeout=connect_timeout,
            )
    else:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                target_host,
                target_port,
                ssl=ssl_ctx,
                server_hostname=target_host if use_tls else None,
            ),
            timeout=connect_timeout,
        )

    sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req_lines = [
        f"GET {req_path} HTTP/1.1",
        f"Host: {host_hdr}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {sec_key}",
        "Sec-WebSocket-Version: 13",
    ]
    for hk, hv in extra_headers or []:
        req_lines.append(f"{hk}: {hv}")
    writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin1"))
    await writer.drain()

    head = await read_http_head(reader, timeout=connect_timeout)
    if head is None:
        writer.close()
        raise ProtocolError("Relay server closed connection during WebSocket handshake")
    status_line, resp_headers = head
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or parts[1] != "101":
        writer.close()
        st_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        raise ProtocolError(f"WebSocket upgrade rejected by relay: {status_line}", status_code=st_code)

    expected_accept = ws_accept_key(sec_key)
    got_accept = (get_header(resp_headers, "sec-websocket-accept") or "").strip()
    if got_accept != expected_accept:
        writer.close()
        raise ProtocolError("Invalid Sec-WebSocket-Accept header from relay server")

    return AsyncWebSocket(reader, writer, is_client=True)
