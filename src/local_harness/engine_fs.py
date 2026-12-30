"""Safe symlink/junction-aware filesystem structure operations (`fs_manage`)."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import stat
from typing import Any, Literal

from .config import LIMITS
from .encoding import decode_text_bytes
from .exceptions import IS_WINDOWS, HarnessError
from .platform_utils import is_path_within
from .session import CheckpointFileEntry


class FilesystemManageMixin:
    """Safe `stat`, `mkdir`, `copy`, `move`, `delete`, cross-host dispatch, and checkpoint delegation."""

    @staticmethod
    def _is_link_or_junction(path: Path) -> bool:
        if path.is_symlink():
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None:
            try:
                if isjunction(str(path)):
                    return True
            except OSError:
                pass
        if IS_WINDOWS:
            try:
                st = os.lstat(path)
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                if getattr(st, "st_file_attributes", 0) & reparse_flag:
                    return True
            except OSError:
                pass
        return False

    def _forget_read_records_under(
        self,
        target: Path,
        *,
        recursive: bool = False,
        session_id: str = "default",
    ) -> None:
        sess = self._get_session(session_id)
        key = self._path_key(target, sess)
        sess.read_records.pop(key, None)
        if recursive:
            prefix = key.rstrip("\\/") + os.sep
            for k in [existing for existing in sess.read_records if existing.startswith(prefix)]:
                sess.read_records.pop(k, None)

    def fs_manage(
        self,
        action: Literal[
            "stat", "mkdir", "copy", "move", "delete", "upload", "download", "checkpoints", "undo"
        ],
        path: str = ".",
        dst: str | None = None,
        recursive: bool = False,
        overwrite: bool = False,
        checkpoint_id: str | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if action == "checkpoints":
            return self.list_checkpoints(session_id=session_id)
        if action == "undo":
            target_cp = (checkpoint_id or "").strip() or path
            return self.undo_checkpoint(target_checkpoint_id=target_cp, session_id=session_id)
        if action == "upload":
            if not dst or not dst.strip():
                raise HarnessError(
                    "`dst` (remote `ssh://<host>/<path>` or remote subpath) is required when action='upload'."
                )
            return self._transfer_host_files(
                direction="upload",
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "download":
            if not dst or not dst.strip():
                raise HarnessError("`dst` (local destination path) is required when action='download'.")
            return self._transfer_host_files(
                direction="download",
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "copy" and dst and (
            path.strip().lower().startswith("ssh://") or dst.strip().lower().startswith("ssh://")
        ):
            src_is_ssh = path.strip().lower().startswith("ssh://")
            dst_is_ssh = dst.strip().lower().startswith("ssh://")
            dir_mode: Literal["upload", "download", "relay"] = (
                "relay" if (src_is_ssh and dst_is_ssh) else ("upload" if dst_is_ssh else "download")
            )
            return self._transfer_host_files(
                direction=dir_mode,
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )

        sess = self._get_session(session_id)
        if sess.is_remote and not path.strip().startswith("@skill:"):
            return self._remote_fs_manage(sess, action, path, dst, recursive, overwrite)

        if action == "stat":
            return self.stat_path(path, session_id=session_id)
        if action == "mkdir":
            return self.mkdir_path(path, session_id=session_id)
        if action == "copy":
            if not dst or not dst.strip():
                raise HarnessError("`dst` is required when action='copy'.")
            return self.copy_path(
                src=path,
                dst=dst,
                recursive=recursive,
                overwrite=overwrite,
                session_id=session_id,
            )
        if action == "move":
            if not dst or not dst.strip():
                raise HarnessError("`dst` is required when action='move'.")
            return self.move_path(src=path, dst=dst, overwrite=overwrite, session_id=session_id)
        if action == "delete":
            return self.delete_path(path=path, recursive=recursive, session_id=session_id)
        raise HarnessError(
            f"Unsupported fs_manage action '{action}'. Expected 'stat', 'mkdir', 'copy', 'move', 'delete', 'upload', 'download', 'checkpoints', or 'undo'."
        )

    def stat_path(self, path: str, session_id: str = "default") -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        entry = self._resolve_entry_path(path, for_write=False, session_id=session_id)
        rel = self._rel(entry, session_id=session_id)
        is_link = self._is_link_or_junction(entry)
        if not os.path.lexists(entry) and not is_link:
            return {"action": "stat", "path": rel, "exists": False}

        lst = os.lstat(entry)
        mtime_iso = datetime.fromtimestamp(lst.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        info: dict[str, Any] = {
            "action": "stat",
            "path": rel,
            "exists": True,
            "mode_octal": oct(stat.S_IMODE(lst.st_mode)),
            "mtime_iso": mtime_iso,
        }
        if is_link:
            info["kind"] = "symlink"
            try:
                info["symlink_target"] = os.readlink(entry)
            except OSError:
                pass
            return info
        if entry.is_dir():
            info["kind"] = "directory"
            try:
                info["entry_count"] = sum(1 for _ in entry.iterdir())
            except OSError:
                pass
            return info

        info["kind"] = "file"
        info["size_bytes"] = lst.st_size
        if lst.st_size <= LIMITS.max_scan_source_bytes:
            try:
                raw = entry.read_bytes()
                dec = decode_text_bytes(raw)
                if dec is not None:
                    info["encoding"] = f"{dec.encoding}{'+bom' if dec.has_utf8_bom else ''}"
                    info["line_ending"] = "CRLF" if dec.uses_crlf else "LF"
                    info["total_lines"] = len(dec.text.replace("\r\n", "\n").splitlines())
                else:
                    info["is_binary"] = True
            except OSError:
                pass
        return info

    def mkdir_path(self, path: str, session_id: str = "default") -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        target = self.resolve_path(path, for_write=True, session_id=session_id)
        rel = self._rel(target, session_id=session_id)
        if target.exists() and not target.is_dir():
            raise HarnessError(f"Cannot create directory '{rel}': a file already exists at that path.")
        existed = target.is_dir()
        target.mkdir(parents=True, exist_ok=True)
        self._audit("mkdir_path", {"path": rel, "already_existed": existed}, session_id=session_id)
        return {"action": "mkdir", "path": rel, "created": not existed, "already_existed": existed}

    def copy_path(
        self,
        src: str,
        dst: str,
        recursive: bool = False,
        overwrite: bool = False,
        session_id: str = "default",
    ) -> dict[str, Any]:
        if not src or not src.strip():
            raise HarnessError("`src` cannot be empty.")
        if not dst or not dst.strip():
            raise HarnessError("`dst` cannot be empty.")
        sess = self._get_session(session_id)
        src_path = self._resolve_entry_path(src, for_write=False, session_id=session_id)
        dst_path = self._resolve_entry_path(dst, for_write=True, session_id=session_id)
        rel_src = self._rel(src_path, session_id=session_id)
        rel_dst = self._rel(dst_path, session_id=session_id)

        src_is_link = self._is_link_or_junction(src_path)
        if not os.path.lexists(src_path) and not src_is_link:
            raise HarnessError(f"Source path does not exist: {rel_src}")
        if self._path_key(src_path, sess) == self._path_key(dst_path, sess):
            raise HarnessError("Source and destination paths are identical.")

        dst_exists = os.path.lexists(dst_path) or self._is_link_or_junction(dst_path)
        if dst_exists and not overwrite:
            raise HarnessError(f"Destination '{rel_dst}' already exists. Pass overwrite=True to replace.")

        cp_id: str | None = None
        if src_is_link:
            link_target = os.readlink(src_path)
            if dst_exists:
                self.delete_path(dst, recursive=False, session_id=session_id, _record_checkpoint=False)
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(link_target, dst_path)
            kind = "symlink"
        elif src_path.is_dir():
            if not recursive:
                raise HarnessError(
                    f"Source '{rel_src}' is a directory. Pass recursive=True to copy directory trees."
                )
            if is_path_within(dst_path, src_path, windows_semantics=self.is_windows):
                raise HarnessError(f"Cannot copy directory '{rel_src}' into a subdirectory of itself.")
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src_path, dst_path, symlinks=True, dirs_exist_ok=overwrite)
            kind = "directory"
        else:
            if dst_exists and dst_path.is_dir() and not self._is_link_or_junction(dst_path):
                raise HarnessError(f"Destination '{rel_dst}' is an existing directory.")
            prev_dst_bytes: bytes | None = None
            dst_was_file = dst_exists and dst_path.is_file() and not self._is_link_or_junction(dst_path)
            if dst_was_file:
                try:
                    if dst_path.stat().st_size <= LIMITS.max_single_checkpoint_bytes:
                        prev_dst_bytes = dst_path.read_bytes()
                except OSError:
                    pass
            raw = src_path.read_bytes()
            self._atomic_write_bytes(dst_path, raw)
            self._record_read(dst_path, raw, session_id=session_id)
            kind = "file"
            if (not dst_exists) or (prev_dst_bytes is not None):
                cp_id = self._record_session_checkpoint(
                    sess,
                    f"copy ({rel_src} -> {rel_dst})",
                    [
                        CheckpointFileEntry(
                            rel_path=rel_dst,
                            target_path=str(dst_path),
                            existed_before=dst_was_file,
                            bytes_before=prev_dst_bytes,
                        )
                    ],
                )

        self._audit(
            "copy_path",
            {"src": rel_src, "dst": rel_dst, "kind": kind, "overwritten": dst_exists},
            session_id=session_id,
        )
        out_copy: dict[str, Any] = {
            "action": "copy",
            "src": rel_src,
            "dst": rel_dst,
            "copied": True,
            "kind": kind,
            "overwritten": dst_exists,
        }
        if cp_id:
            out_copy["checkpoint_id"] = cp_id
        return out_copy

    def delete_path(
        self,
        path: str,
        recursive: bool = False,
        session_id: str = "default",
        *,
        _record_checkpoint: bool = True,
    ) -> dict[str, Any]:
        if not path or not path.strip():
            raise HarnessError("`path` cannot be empty.")
        sess = self._get_session(session_id)
        target = self._resolve_entry_path(path, for_write=True, session_id=session_id)
        with self._state_lock:
            ws_root = sess.workspace_root

        if self._path_key(target, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to delete workspace root directory itself.")
        if not self.allow_outside_workspace and is_path_within(
            ws_root, target, windows_semantics=self.is_windows
        ):
            raise HarnessError("Refusing to delete workspace root or its ancestor directory.")

        if not os.path.lexists(target) and not self._is_link_or_junction(target):
            raise HarnessError(f"Path does not exist: {self._rel(target, session_id=session_id)}")

        rel = self._rel(target, session_id=session_id)
        is_link = self._is_link_or_junction(target)
        cp_id: str | None = None

        if is_link:
            st = os.lstat(target)
            if self.is_windows and (
                stat.S_ISDIR(st.st_mode)
                or getattr(os.path, "isjunction", lambda _: False)(str(target))
            ):
                os.rmdir(target)
            else:
                try:
                    os.unlink(target)
                except (IsADirectoryError, PermissionError):
                    if self.is_windows:
                        os.rmdir(target)
                    else:
                        raise
            kind = "symlink"
            self._forget_read_records_under(target, recursive=False, session_id=session_id)
        elif target.is_dir():
            if not recursive:
                if any(target.iterdir()):
                    raise HarnessError(
                        f"Directory '{rel}' is not empty. Pass recursive=True to delete recursively."
                    )
                target.rmdir()
            else:
                def _handle_remove_readonly(func: Any, fpath: str, exc_info: Any) -> None:
                    _ = exc_info
                    p_obj = Path(fpath)
                    if not self._is_link_or_junction(p_obj):
                        os.chmod(fpath, stat.S_IWRITE)
                    func(fpath)

                shutil.rmtree(target, onerror=_handle_remove_readonly)
            kind = "directory"
            self._forget_read_records_under(target, recursive=True, session_id=session_id)
        else:
            del_snap: bytes | None = None
            try:
                if target.stat().st_size <= LIMITS.max_single_checkpoint_bytes:
                    del_snap = target.read_bytes()
            except OSError:
                pass
            try:
                target.unlink()
            except PermissionError:
                if self.is_windows:
                    os.chmod(target, stat.S_IWRITE)
                    target.unlink()
                else:
                    raise
            kind = "file"
            self._forget_read_records_under(target, recursive=False, session_id=session_id)
            if _record_checkpoint and del_snap is not None:
                cp_id = self._record_session_checkpoint(
                    sess,
                    f"delete ({rel})",
                    [
                        CheckpointFileEntry(
                            rel_path=rel,
                            target_path=str(target),
                            existed_before=True,
                            bytes_before=del_snap,
                        )
                    ],
                )

        with self._state_lock:
            if not sess.current_cwd.exists():
                sess.current_cwd = sess.workspace_root

        self._audit(
            "delete_path",
            {"path": rel, "kind": kind, "recursive": recursive},
            session_id=session_id,
        )
        out_del: dict[str, Any] = {
            "action": "delete",
            "path": rel,
            "deleted": True,
            "kind": kind,
            "recursive": recursive,
        }
        if cp_id:
            out_del["checkpoint_id"] = cp_id
        return out_del

    def move_path(
        self,
        src: str,
        dst: str,
        overwrite: bool = False,
        session_id: str = "default",
        *,
        _record_checkpoint: bool = True,
    ) -> dict[str, Any]:
        if not src or not src.strip():
            raise HarnessError("`src` cannot be empty.")
        if not dst or not dst.strip():
            raise HarnessError("`dst` cannot be empty.")

        sess = self._get_session(session_id)
        src_path = self._resolve_entry_path(src, for_write=True, session_id=session_id)
        dst_path = self._resolve_entry_path(dst, for_write=True, session_id=session_id)

        with self._state_lock:
            ws_root = sess.workspace_root

        if self._path_key(src_path, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to move workspace root directory itself.")
        if self._path_key(dst_path, sess) == self._path_key(ws_root, sess):
            raise HarnessError("Refusing to overwrite workspace root directory itself.")

        if not os.path.lexists(src_path) and not self._is_link_or_junction(src_path):
            raise HarnessError(f"Source path does not exist: {self._rel(src_path, session_id=session_id)}")

        if str(src_path) == str(dst_path):
            raise HarnessError("Source and destination paths are identical.")

        same_key = self._path_key(src_path, sess) == self._path_key(dst_path, sess)
        src_is_link = self._is_link_or_junction(src_path)
        src_is_real_dir = not src_is_link and src_path.is_dir()

        if (
            src_is_real_dir
            and not same_key
            and is_path_within(dst_path, src_path, windows_semantics=self.is_windows)
        ):
            raise HarnessError(
                f"Cannot move directory '{self._rel(src_path, session_id=session_id)}' into a subdirectory of itself."
            )

        src_is_regular_file = not src_is_link and src_path.is_file()
        src_snap: bytes | None = None
        dst_snap: bytes | None = None
        dst_was_regular_file = False
        if _record_checkpoint and src_is_regular_file and not same_key:
            try:
                if src_path.stat().st_size <= LIMITS.max_single_checkpoint_bytes:
                    src_snap = src_path.read_bytes()
            except OSError:
                pass

        dst_existed = not same_key and (
            os.path.lexists(dst_path) or self._is_link_or_junction(dst_path)
        )
        if dst_existed:
            if not overwrite:
                raise HarnessError(
                    f"Destination '{self._rel(dst_path, session_id=session_id)}' already exists. "
                    "Pass overwrite=True to replace it."
                )
            dst_is_link = self._is_link_or_junction(dst_path)
            if not dst_is_link and dst_path.is_dir():
                raise HarnessError(
                    f"Destination '{self._rel(dst_path, session_id=session_id)}' is an existing directory; "
                    "delete it explicitly first."
                )
            if _record_checkpoint and not dst_is_link and dst_path.is_file():
                dst_was_regular_file = True
                try:
                    if dst_path.stat().st_size <= LIMITS.max_single_checkpoint_bytes:
                        dst_snap = dst_path.read_bytes()
                except OSError:
                    pass
            if dst_is_link:
                st = os.lstat(dst_path)
                if self.is_windows and (
                    stat.S_ISDIR(st.st_mode)
                    or getattr(os.path, "isjunction", lambda _: False)(str(dst_path))
                ):
                    os.rmdir(dst_path)
                else:
                    os.unlink(dst_path)
            else:
                dst_path.unlink()
            self._forget_read_records_under(dst_path, recursive=False, session_id=session_id)

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src_path, dst_path)
        except OSError:
            shutil.move(str(src_path), str(dst_path))

        src_key = self._path_key(src_path, sess)
        dst_key = self._path_key(dst_path, sess)
        if src_key != dst_key and src_key in sess.read_records:
            sess.read_records[dst_key] = sess.read_records.pop(src_key)

        rel_src = self._rel(src_path, session_id=session_id)
        rel_dst = self._rel(dst_path, session_id=session_id)
        cp_id: str | None = None
        if _record_checkpoint and src_snap is not None and ((not dst_was_regular_file) or dst_snap is not None):
            cp_id = self._record_session_checkpoint(
                sess,
                f"move ({rel_src} -> {rel_dst})",
                [
                    CheckpointFileEntry(
                        rel_path=rel_src,
                        target_path=str(src_path),
                        existed_before=True,
                        bytes_before=src_snap,
                    ),
                    CheckpointFileEntry(
                        rel_path=rel_dst,
                        target_path=str(dst_path),
                        existed_before=dst_was_regular_file,
                        bytes_before=dst_snap,
                    ),
                ],
            )
        with self._state_lock:
            if not sess.current_cwd.exists():
                sess.current_cwd = sess.workspace_root

        self._audit(
            "move_path",
            {"src": rel_src, "dst": rel_dst, "overwritten": dst_existed},
            session_id=session_id,
        )
        out_move: dict[str, Any] = {
            "action": "move",
            "src": rel_src,
            "dst": rel_dst,
            "moved": True,
            "overwritten": dst_existed,
        }
        if cp_id:
            out_move["checkpoint_id"] = cp_id
        return out_move
