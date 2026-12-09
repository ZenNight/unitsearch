"""Parser MS-SHLLINK (.lnk) e extrator de JumpLists (Automatic/CustomDestinations)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from ..utils import filetime_to_iso

LNK_MAGIC = (
    b"\x4c\x00\x00\x00"
    b"\x01\x14\x02\x00\x00\x00\x00\x00"
    b"\xc0\x00\x00\x00\x00\x00\x00\x46"
)

# LinkFlags (offset 0x14)
HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080


@dataclass
class LnkData:
    target_path: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    creation_utc: Optional[str] = None
    access_utc: Optional[str] = None
    write_utc: Optional[str] = None
    file_size: int = 0

    @property
    def best_path(self) -> str:
        return self.target_path or self.relative_path or self.icon_location


def _read_cstr_ansi(data: bytes, offset: int, limit: int) -> str:
    if offset <= 0 or offset >= limit:
        return ""
    end = data.find(b"\x00", offset, limit)
    if end < 0:
        end = limit
    return data[offset:end].decode("cp1252", errors="replace").strip()


def _read_cstr_utf16(data: bytes, offset: int, limit: int) -> str:
    if offset <= 0 or offset + 2 > limit:
        return ""
    pos = offset
    while pos + 2 <= limit:
        if data[pos] == 0 and data[pos + 1] == 0:
            break
        pos += 2
    return data[offset:pos].decode("utf-16-le", errors="replace").strip()


def _read_counted_string(data: bytes, pos: int, is_unicode: bool) -> tuple[str, int]:
    if pos + 2 > len(data):
        return "", len(data)
    char_count = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    byte_len = char_count * (2 if is_unicode else 1)
    if byte_len > 32768 or pos + byte_len > len(data):
        return "", len(data)
    raw = data[pos: pos + byte_len]
    text = raw.decode("utf-16-le" if is_unicode else "cp1252", errors="replace").strip("\x00 ")
    return text, pos + byte_len


def parse_lnk_bytes(data: bytes, start: int = 0) -> Optional[LnkData]:
    """Faz parse de um registro MS-SHLLINK iniciando em `start`."""
    if len(data) - start < 0x4C:
        return None
    if data[start: start + 20] != LNK_MAGIC:
        return None

    flags = struct.unpack_from("<I", data, start + 0x14)[0]
    c_ft, a_ft, w_ft = struct.unpack_from("<QQQ", data, start + 0x1C)
    file_size = struct.unpack_from("<I", data, start + 0x34)[0]

    out = LnkData(
        creation_utc=filetime_to_iso(c_ft),
        access_utc=filetime_to_iso(a_ft),
        write_utc=filetime_to_iso(w_ft),
        file_size=file_size,
    )

    pos = start + 0x4C

    # 1. LinkTargetIDList
    if flags & HAS_LINK_TARGET_ID_LIST:
        if pos + 2 > len(data):
            return out
        idlist_size = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + idlist_size
        if pos > len(data):
            return out

    # 2. LinkInfo
    if flags & HAS_LINK_INFO:
        if pos + 28 > len(data):
            return out
        li_size, li_hdr_size, li_flags = struct.unpack_from("<III", data, pos)
        li_end = min(pos + li_size, len(data))
        if li_size >= 28 and li_hdr_size >= 0x1C:
            local_base_off = struct.unpack_from("<I", data, pos + 0x10)[0]
            common_suffix_off = struct.unpack_from("<I", data, pos + 0x18)[0]
            base_path = ""
            suffix = ""
            if li_hdr_size >= 0x24 and pos + 0x24 <= li_end:
                local_base_u = struct.unpack_from("<I", data, pos + 0x1C)[0]
                common_suffix_u = struct.unpack_from("<I", data, pos + 0x20)[0]
                if local_base_u and (li_flags & 0x1):
                    base_path = _read_cstr_utf16(data, pos + local_base_u, li_end)
                if common_suffix_u:
                    suffix = _read_cstr_utf16(data, pos + common_suffix_u, li_end)
            if not base_path and local_base_off and (li_flags & 0x1):
                base_path = _read_cstr_ansi(data, pos + local_base_off, li_end)
            if not suffix and common_suffix_off:
                suffix = _read_cstr_ansi(data, pos + common_suffix_off, li_end)
            if base_path:
                out.target_path = (base_path.rstrip("\\") + "\\" + suffix.lstrip("\\")) if suffix else base_path
        pos += li_size
        if pos > len(data):
            return out

    # 3. StringData
    is_uni = bool(flags & IS_UNICODE)
    if flags & HAS_NAME:
        _, pos = _read_counted_string(data, pos, is_uni)
    if flags & HAS_RELATIVE_PATH:
        out.relative_path, pos = _read_counted_string(data, pos, is_uni)
    if flags & HAS_WORKING_DIR:
        out.working_dir, pos = _read_counted_string(data, pos, is_uni)
    if flags & HAS_ARGUMENTS:
        out.arguments, pos = _read_counted_string(data, pos, is_uni)
    if flags & HAS_ICON_LOCATION:
        out.icon_location, pos = _read_counted_string(data, pos, is_uni)

    return out


def parse_lnk_file(path: str) -> Optional[LnkData]:
    try:
        with open(path, "rb") as f:
            raw = f.read(1024 * 1024)
        return parse_lnk_bytes(raw, 0)
    except OSError:
        return None


def extract_jumplist_lnks(path: str, max_entries: int = 200) -> list[LnkData]:
    """Extrai registros MS-SHLLINK embutidos em arquivos Automatic/CustomDestinations."""
    try:
        with open(path, "rb") as f:
            raw = f.read(8 * 1024 * 1024)
    except OSError:
        return []
    return extract_jumplist_lnks_bytes(raw, max_entries=max_entries)


def extract_jumplist_lnks_bytes(raw: bytes, max_entries: int = 200) -> list[LnkData]:
    results: list[LnkData] = []
    pos = 0
    seen: set[tuple[str, str]] = set()
    while len(results) < max_entries:
        idx = raw.find(LNK_MAGIC, pos)
        if idx < 0:
            break
        parsed = parse_lnk_bytes(raw, idx)
        if parsed and parsed.best_path:
            key = (parsed.best_path.lower(), (parsed.arguments or "").lower())
            if key not in seen:
                seen.add(key)
                results.append(parsed)
        pos = idx + 20
    return results
