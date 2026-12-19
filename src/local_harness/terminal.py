"""Cross-platform PTY/ConPTY background task buffer with tail-priority (20/80) truncation."""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from .exceptions import IS_WINDOWS
from .platform_utils import strip_ansi_sequences

try:
    import pty
    import termios

    HAS_POSIX_PTY = not IS_WINDOWS
except ImportError:
    pty = None  # type: ignore[assignment]
    termios = None  # type: ignore[assignment]
    HAS_POSIX_PTY = False

try:
    if IS_WINDOWS:
        from winpty import PtyProcess as WinPtyProcess  # type: ignore[import-not-found]

        HAS_WINPTY = True
    else:
        WinPtyProcess = None
        HAS_WINPTY = False
except ImportError:
    WinPtyProcess = None
    HAS_WINPTY = False


@dataclass
class BackgroundTask:
    task_id: str
    command: str
    shell: str
    backend: Literal["posix-pty", "winpty-conpty", "pipe"]
    cwd: str
    pid: int
    started_at: float
    process: subprocess.Popen[bytes] | None = None
    master_fd: int | None = None
    winpty_proc: Any | None = None
    ended_at: float | None = None
    exit_code: int | None = None
    max_buffer_bytes: int = 1_048_576  # 1 MiB ring buffer
    session_id: str = "default"
    exit_notified: bool = False
    _chunks: bytearray = field(default_factory=bytearray)
    _read_cursor: int = 0
    _truncated_head_bytes: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _reader_thread: threading.Thread | None = None

    def append_output(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self._chunks.extend(data)
            overflow = len(self._chunks) - self.max_buffer_bytes
            if overflow > 0:
                del self._chunks[:overflow]
                self._truncated_head_bytes += overflow
                self._read_cursor = max(0, self._read_cursor - overflow)

    def read_new_output(self, *, strip_ansi: bool = False) -> str:
        with self._lock:
            new_bytes = bytes(self._chunks[self._read_cursor :])
            self._read_cursor = len(self._chunks)
        text = new_bytes.decode("utf-8", errors="replace")
        return strip_ansi_sequences(text) if strip_ansi else text

    def get_full_decoded_output(self, *, strip_ansi: bool = False) -> tuple[str, int]:
        with self._lock:
            raw = bytes(self._chunks)
            truncated_bytes = self._truncated_head_bytes
        text = raw.decode("utf-8", errors="replace")
        if strip_ansi:
            text = strip_ansi_sequences(text)
        return text, truncated_bytes

    def read_all_output(
        self,
        max_chars: int = 24_000,
        *,
        strip_ansi: bool = False,
        head_ratio: float = 0.2,
    ) -> str:
        """
        Tail-priority truncation (20% head + 80% tail by default): preserves command startup banner
        at the top while keeping full compiler/pytest failure stack traces at the bottom.
        """
        text, truncated = self.get_full_decoded_output(strip_ansi=strip_ansi)
        if len(text) > max_chars:
            head_chars = max(256, int(max_chars * head_ratio))
            tail_chars = max(256, max_chars - head_chars)
            omitted = len(text) - (head_chars + tail_chars)
            if omitted > 0:
                text = (
                    f"{text[:head_chars]}\n"
                    f"... [omitted {omitted} chars from middle; tail-priority preserved bottom {tail_chars} chars] ...\n"
                    f"{text[-tail_chars:]}"
                )
        if truncated > 0:
            text = f"[ring-buffer dropped {truncated} older bytes]\n{text}"
        return text

    def poll(self) -> int | None:
        if self.exit_code is not None:
            return self.exit_code
        if self.winpty_proc is not None:
            if not self.winpty_proc.isalive():
                rc = self.winpty_proc.exitstatus
                self.exit_code = 0 if rc is None else int(rc)
                if self.ended_at is None:
                    self.ended_at = time.time()
            return self.exit_code
        if self.process is not None:
            rc = self.process.poll()
            if rc is not None:
                self.exit_code = rc
                if self.ended_at is None:
                    self.ended_at = time.time()
        return self.exit_code
