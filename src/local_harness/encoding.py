"""Smart cross-platform text encoding, BOM, and line-ending preservation."""

from __future__ import annotations

from dataclasses import dataclass

from .exceptions import IS_WINDOWS


@dataclass
class DecodedTextFile:
    text: str
    encoding: str
    has_utf8_bom: bool
    uses_crlf: bool


def decode_text_bytes(raw: bytes) -> DecodedTextFile | None:
    """
    Decode text bytes while preserving exact Windows/Linux encoding metadata:
      - UTF-8 with BOM (`utf-8-sig`)
      - UTF-16 LE / BE with BOM (Windows PowerShell / .reg / Visual Studio files)
      - Standard UTF-8
      - Windows Chinese / CJK `gb18030` (superset of CP936 / GBK)
    Returns `None` if the byte stream appears to be a true binary file.
    """
    if len(raw) == 0:
        return DecodedTextFile(
            text="",
            encoding="utf-8",
            has_utf8_bom=False,
            uses_crlf=IS_WINDOWS,
        )

    has_utf8_bom = False
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            text = raw[3:].decode("utf-8")
            has_utf8_bom = True
            encoding = "utf-8"
        except UnicodeDecodeError:
            return None
    elif raw.startswith(b"\xff\xfe"):
        try:
            text = raw.decode("utf-16")
            encoding = "utf-16-le-bom"
        except UnicodeDecodeError:
            return None
    elif raw.startswith(b"\xfe\xff"):
        try:
            text = raw.decode("utf-16")
            encoding = "utf-16-be-bom"
        except UnicodeDecodeError:
            return None
    else:
        if b"\x00" in raw[:8192]:
            return None
        try:
            text = raw.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                text = raw.decode("gb18030")
                encoding = "gb18030"
            except UnicodeDecodeError:
                text = raw.decode("utf-8", errors="replace")
                encoding = "utf-8"

    crlf_count = text.count("\r\n")
    lf_count = text.count("\n")
    uses_crlf = crlf_count > 0 and crlf_count >= (lf_count / 2)
    return DecodedTextFile(
        text=text,
        encoding=encoding,
        has_utf8_bom=has_utf8_bom,
        uses_crlf=uses_crlf,
    )


def encode_text_bytes(
    text_lf: str,
    *,
    encoding: str = "utf-8",
    has_utf8_bom: bool = False,
    uses_crlf: bool = False,
) -> bytes:
    normalized = text_lf.replace("\r\n", "\n")
    final_str = normalized.replace("\n", "\r\n") if uses_crlf else normalized

    if encoding == "utf-16-le-bom":
        return b"\xff\xfe" + final_str.encode("utf-16-le")
    if encoding == "utf-16-be-bom":
        return b"\xfe\xff" + final_str.encode("utf-16-be")
    if encoding == "gb18030":
        try:
            return final_str.encode("gb18030")
        except UnicodeEncodeError:
            return final_str.encode("utf-8")

    payload = final_str.encode("utf-8")
    return (b"\xef\xbb\xbf" + payload) if has_utf8_bom else payload
