"""Parser binário de arquivos de metadados $I* da Lixeira do Windows ($Recycle.Bin)."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Optional

from ..utils import filetime_to_iso


@dataclass
class RecycleBinEntry:
    meta_file: str
    original_path: str
    original_size: int
    deleted_utc: Optional[str]
    version: int
    data_file_exists: bool = False


def parse_recycle_i_bytes(data: bytes, meta_file: str = "") -> Optional[RecycleBinEntry]:
    """Parseia um arquivo $I* (v1 = Vista/Win7/8, v2 = Win10/11).

    v1: uint64 version(1) | uint64 size | uint64 deleted_ft | wchar[260] path (520B)
    v2: uint64 version(2) | uint64 size | uint64 deleted_ft | uint32 char_len | wchar[char_len] path
    """
    if len(data) < 28:
        return None
    version, orig_size, deleted_ft = struct.unpack_from("<QQQ", data, 0)
    deleted_utc = filetime_to_iso(deleted_ft)

    if version == 1:
        raw_path = data[24: 24 + 520]
        orig_path = raw_path.decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
    elif version == 2:
        char_len = struct.unpack_from("<I", data, 24)[0]
        if char_len == 0 or char_len > 32768:
            return None
        byte_len = min(char_len * 2, len(data) - 28)
        raw_path = data[28: 28 + byte_len]
        orig_path = raw_path.decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
    else:
        return None

    if not orig_path:
        return None

    data_exists = False
    if meta_file:
        base = os.path.basename(meta_file)
        if base.upper().startswith("$I"):
            r_path = os.path.join(os.path.dirname(meta_file), "$R" + base[2:])
            data_exists = os.path.exists(r_path)

    return RecycleBinEntry(
        meta_file=meta_file,
        original_path=orig_path,
        original_size=orig_size,
        deleted_utc=deleted_utc,
        version=version,
        data_file_exists=data_exists,
    )


def parse_recycle_i_file(path: str) -> Optional[RecycleBinEntry]:
    try:
        with open(path, "rb") as f:
            raw = f.read(65536)
        return parse_recycle_i_bytes(raw, meta_file=path)
    except OSError:
        return None
