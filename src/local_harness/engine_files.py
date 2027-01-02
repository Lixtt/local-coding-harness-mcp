"""Compatibility façade composing `engine_read`, `engine_edit`, and `engine_fs` mixins."""

from __future__ import annotations

from .engine_edit import FileEditAndPatchMixin
from .engine_fs import FilesystemManageMixin
from .engine_read import (
    MAX_INLINE_NOTEBOOK_BYTES,
    MAX_INLINE_TEXT_BYTES,
    MAX_SCAN_SOURCE_FILE_BYTES,
    MAX_VIEW_LINE_CHARS,
    MAX_VIEW_OUTPUT_CHARS,
    FileReadAndOutlineMixin,
    _format_numbered_lines_bounded,
    _is_macos_dataless_cloud_file,
    _resolve_symbol_line_window,
    _split_inline_line_slice,
    _split_inline_symbol_slice,
    _stream_large_file_or_binary_guard,
)


class FileOperationsMixin(
    FileReadAndOutlineMixin,
    FileEditAndPatchMixin,
    FilesystemManageMixin,
):
    """Combined file reading, AST outlining, adaptive editing, atomic patching, and safe fs_manage."""


__all__ = [
    "FileOperationsMixin",
    "FileReadAndOutlineMixin",
    "FileEditAndPatchMixin",
    "FilesystemManageMixin",
    "MAX_INLINE_TEXT_BYTES",
    "MAX_INLINE_NOTEBOOK_BYTES",
    "MAX_VIEW_LINE_CHARS",
    "MAX_VIEW_OUTPUT_CHARS",
    "MAX_SCAN_SOURCE_FILE_BYTES",
    "_format_numbered_lines_bounded",
    "_is_macos_dataless_cloud_file",
    "_resolve_symbol_line_window",
    "_split_inline_line_slice",
    "_split_inline_symbol_slice",
    "_stream_large_file_or_binary_guard",
]
