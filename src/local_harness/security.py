"""Pure-ASGI streaming-safe auth middleware, /healthz fingerprint minimization, and Uvicorn log redaction."""

from __future__ import annotations

import copy
import hmac
import json
import logging
import os
import platform
import socket
import urllib.parse
from typing import Any, Callable

from .build_info import get_runtime_build_info
from .config import NAMING
from .exceptions import HARNESS_VERSION

_RUNTIME_BUILD_INFO = get_runtime_build_info()


class HarnessSecurityMiddleware:
    """Pure ASGI middleware (zero body buffering, preserving Streamable HTTP / SSE streams)."""

    _LOOPBACK_HOSTS = {"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"}

    def __init__(
        self,
        app: Callable[..., Any],
        bearer_token: str | None = None,
        url_secret: str | None = None,
        node_name: str | None = None,
    ) -> None:
        self.app = app
        self.bearer_token = bearer_token.strip() if bearer_token else None
        self.url_secret = url_secret.strip().strip("/") if url_secret else None
        resolved_node = (
            node_name
            or os.environ.get("HARNESS_NODE_NAME")
            or platform.node()
            or socket.gethostname()
            or "localhost"
        )
        self.node_name = resolved_node.strip() or "localhost"

    @classmethod
    def _is_direct_loopback(cls, scope: dict[str, Any]) -> bool:
        client = scope.get("client")
        if not client or not isinstance(client, (tuple, list)) or len(client) < 1:
            return False
        client_host = str(client[0] or "").strip().lower()
        if client_host not in cls._LOOPBACK_HOSTS:
            return False

        headers = {
            k.decode("latin1").lower(): v.decode("latin1").strip()
            for k, v in scope.get("headers", [])
        }
        xff = headers.get("x-forwarded-for", "")
        if xff:
            hops = [h.strip().lower() for h in xff.split(",") if h.strip()]
            if any(h not in cls._LOOPBACK_HOSTS for h in hops):
                return False
        for proxy_hdr in ("x-real-ip", "cf-connecting-ip"):
            val = headers.get(proxy_hdr, "").lower()
            if val and val not in cls._LOOPBACK_HOSTS:
                return False
        if headers.get("forwarded") or headers.get("x-forwarded-host") or headers.get("x-forwarded-proto"):
            if not xff:
                return False
        return True

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "/")
        if path == "/healthz":
            payload: dict[str, Any] = {"status": "ok"}
            if self._is_direct_loopback(scope):
                payload.update(
                    {
                        "service": NAMING.service_id,
                        "version": HARNESS_VERSION,
                        "node_name": self.node_name,
                        "platform": platform.system(),
                        "commit": _RUNTIME_BUILD_INFO.get("commit"),
                        "code_fingerprint": _RUNTIME_BUILD_INFO.get("code_fingerprint"),
                        "pid": os.getpid(),
                    }
                )
            await self._send_json(send, 200, payload)
            return

        matched_url_secret = False
        rewritten_scope = scope
        if self.url_secret:
            first_seg, sep, rest_path = (path[1:] if path.startswith("/") else "").partition("/")
            if path.startswith("/") and hmac.compare_digest(first_seg, self.url_secret):
                matched_url_secret = True
                new_path = f"/{rest_path}" if sep else "/"
                rewritten_scope = dict(scope)
                rewritten_scope["path"] = new_path
                if "raw_path" in scope:
                    rewritten_scope["raw_path"] = new_path.encode("utf-8")

        if self.bearer_token or self.url_secret:
            authorized = matched_url_secret
            if not authorized and self.bearer_token:
                headers = {
                    k.decode("latin1").lower(): v.decode("latin1")
                    for k, v in scope.get("headers", [])
                }
                auth_header = headers.get("authorization", "")
                if auth_header.lower().startswith("bearer "):
                    candidate = auth_header[7:].strip()
                    authorized = hmac.compare_digest(candidate, self.bearer_token)
                if not authorized:
                    qs = urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin1"))
                    q_tok = (qs.get("token") or [""])[0]
                    if q_tok:
                        authorized = hmac.compare_digest(q_tok, self.bearer_token)

            if not authorized:
                await self._send_json(
                    send,
                    401,
                    {
                        "error": "unauthorized",
                        "detail": "Valid Bearer token or secret connector path required.",
                    },
                )
                return

        await self.app(rewritten_scope, receive, send)

    @staticmethod
    async def _send_json(send: Any, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class SecretRedactingLogFilter(logging.Filter):
    """Redact HARNESS_URL_SECRET and HARNESS_AUTH_TOKEN from Uvicorn access/error logs."""

    def __init__(self, secrets_to_mask: list[str]) -> None:
        super().__init__()
        self._secrets = [s.strip() for s in secrets_to_mask if s and len(s.strip()) >= 6]

    def _scrub(self, value: Any) -> Any:
        if isinstance(value, str):
            out = value
            for sec in self._secrets:
                if sec in out:
                    out = out.replace(sec, "<secret>")
            return out
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True
        record.msg = self._scrub(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._scrub(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._scrub(v) for k, v in record.args.items()}
        return True


def install_uvicorn_secret_redaction(*secrets_to_mask: str | None) -> SecretRedactingLogFilter:
    valid = [s for s in secrets_to_mask if s and len(s.strip()) >= 6]
    flt = SecretRedactingLogFilter(valid)
    for logger_name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        lg = logging.getLogger(logger_name)
        lg.addFilter(flt)
    return flt


def copy_uvicorn_log_config_with_redaction(*secrets_to_mask: str | None) -> dict[str, Any]:
    import uvicorn.config

    cfg = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    valid = [s for s in secrets_to_mask if s and len(s.strip()) >= 6]
    if valid:
        cfg.setdefault("filters", {})["secret_redactor"] = {
            "()": SecretRedactingLogFilter,
            "secrets_to_mask": valid,
        }
        for handler_cfg in cfg.get("handlers", {}).values():
            if isinstance(handler_cfg, dict):
                filters = list(handler_cfg.get("filters") or [])
                if "secret_redactor" not in filters:
                    filters.append("secret_redactor")
                handler_cfg["filters"] = filters
    return cfg
