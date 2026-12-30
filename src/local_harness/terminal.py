"""Cross-platform PTY/ConPTY background task buffer with tail-priority (20/80) truncation."""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from .config import LIMITS, NAMING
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
    max_buffer_bytes: int = LIMITS.task_ring_buffer_bytes
    session_id: str = NAMING.default_session_id
    exit_notified: bool = False
    spill_log_path: str | None = None
    pgid: int = 0
    cleanup_group_on_exit: bool = False
    leader_start_ticks: int = 0
    win_job: int = 0
    win_child_ft: dict[int, int] = field(default_factory=dict)
    adopted: bool = False
    spilled_total_bytes: int = -1
    _chunks: bytearray = field(default_factory=bytearray)
    _read_cursor: int = 0
    _regex_cursor_chars: int = 0
    _truncated_head_bytes: int = 0
    _total_appended_bytes: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _reader_thread: threading.Thread | None = None
    _output_event: threading.Event = field(default_factory=threading.Event)
    _done_event: threading.Event = field(default_factory=threading.Event)

    @property
    def total_appended_bytes(self) -> int:
        with self._lock:
            return self._total_appended_bytes

    def append_output(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self._chunks.extend(data)
            self._total_appended_bytes += len(data)
            overflow = len(self._chunks) - self.max_buffer_bytes
            if overflow > 0:
                del self._chunks[:overflow]
                self._truncated_head_bytes += overflow
                self._read_cursor = max(0, self._read_cursor - overflow)
                self._regex_cursor_chars = max(0, self._regex_cursor_chars - overflow)
        self._output_event.set()

    def mark_exited(self) -> None:
        """Signal waiters immediately once the reader thread has drained EOF and exited."""
        self._output_event.set()
        self._done_event.set()

    def wait_done(self, timeout: float) -> bool:
        if self._done_event.is_set() or self.poll() is not None:
            return True
        return self._done_event.wait(timeout=max(0.0, timeout))

    def wait_output_or_done(self, timeout: float) -> bool:
        if self._done_event.is_set():
            return True
        if self._output_event.is_set():
            self._output_event.clear()
            return True
        woke = self._output_event.wait(timeout=max(0.0, timeout))
        if woke and not self._done_event.is_set():
            self._output_event.clear()
        return woke

    def read_unmatched_for_regex(self, *, strip_ansi: bool = False) -> tuple[str, int]:
        """Return `(tail_text_since_last_regex_match, base_char_offset)` for non-repeating regex waits."""
        text, _ = self.get_full_decoded_output(strip_ansi=strip_ansi)
        with self._lock:
            cursor = min(self._regex_cursor_chars, len(text))
        return text[cursor:], cursor

    def advance_regex_cursor(self, new_offset: int) -> None:
        with self._lock:
            self._regex_cursor_chars = max(self._regex_cursor_chars, new_offset)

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
        head_chars = max(256, int(max_chars * head_ratio))
        tail_chars = max(256, max_chars - head_chars)
        with self._lock:
            raw_len = len(self._chunks)
            truncated = self._truncated_head_bytes

        if raw_len > head_chars * 4 + tail_chars * 4 + 32_768 and max_chars > 0:
            head_raw_len = head_chars * 4 + 8_192
            tail_raw_len = tail_chars * 4 + 16_384
            with self._lock:
                head_raw = bytes(self._chunks[:head_raw_len])
                tail_raw = bytes(self._chunks[-tail_raw_len:]) if tail_raw_len < raw_len else bytes(self._chunks)
            nl_pos = tail_raw.find(b"\n")
            if 0 <= nl_pos < len(tail_raw) - tail_chars:
                tail_raw = tail_raw[nl_pos + 1 :]
            head_txt = head_raw.decode("utf-8", errors="replace")
            tail_txt = tail_raw.decode("utf-8", errors="replace")
            if strip_ansi:
                head_txt = strip_ansi_sequences(head_txt)
                tail_txt = strip_ansi_sequences(tail_txt)
            text = (
                f"{head_txt[:head_chars].rstrip()}\n"
                f"... [omitted middle content ({raw_len} buffered bytes); tail-priority preserved bottom {tail_chars} chars] ...\n"
                f"{tail_txt[-tail_chars:]}"
            )
        else:
            text, truncated = self.get_full_decoded_output(strip_ansi=strip_ansi)
            if len(text) > max_chars:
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
                self._done_event.set()
        return self.exit_code
