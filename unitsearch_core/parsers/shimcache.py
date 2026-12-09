"""Parser binário do ShimCache / AppCompatCache (Windows 10/11 formato '10ts')."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from ..utils import filetime_to_iso


@dataclass
class ShimCacheEntry:
    path: str
    last_modified_utc: Optional[str]
    order_index: int


def parse_shimcache_win10(data: bytes) -> list[ShimCacheEntry]:
    """Parseia o blob binário AppCompatCache (Win10/Win11 assinatura '10ts').

    Layout por entrada:
      +0x00: b'10ts' (4B)
      +0x04: unknown (4B)
      +0x08: entry_size (uint32 LE) — tamanho dos dados após o cabeçalho de 12 bytes
      +0x0C: path_len (uint16 LE, em bytes UTF-16LE)
      +0x0E: path (path_len bytes UTF-16LE)
      +0x0E + path_len: last_modified FILETIME (uint64 LE)
    """
    entries: list[ShimCacheEntry] = []
    if not data or len(data) < 0x38:
        return entries

    # Header dword indica offset das entradas (0x30 ou 0x34); fallback: busca '10ts'
    header_off = struct.unpack_from("<I", data, 0)[0]
    if 4 <= header_off <= len(data) - 16 and data[header_off: header_off + 4] == b"10ts":
        pos = header_off
    else:
        pos = data.find(b"10ts")
        if pos < 0:
            return entries

    idx = 0
    total = len(data)
    while pos + 14 <= total and idx < 20_000:
        if data[pos: pos + 4] != b"10ts":
            # Tenta resincronizar caso haja padding
            nxt = data.find(b"10ts", pos + 1)
            if nxt < 0:
                break
            pos = nxt
            if pos + 14 > total:
                break

        entry_size = struct.unpack_from("<I", data, pos + 8)[0]
        if entry_size < 2 or pos + 12 + entry_size > total:
            break

        path_len = struct.unpack_from("<H", data, pos + 12)[0]
        path_start = pos + 14
        path_end = path_start + path_len
        if path_len > 0 and path_end <= pos + 12 + entry_size:
            raw_path = data[path_start:path_end].decode("utf-16-le", errors="replace").rstrip("\x00")
            if raw_path.startswith("\\??\\"):
                raw_path = raw_path[4:]
            ts_iso = None
            if path_end + 8 <= pos + 12 + entry_size:
                ft = struct.unpack_from("<Q", data, path_end)[0]
                ts_iso = filetime_to_iso(ft)
            if raw_path:
                entries.append(ShimCacheEntry(path=raw_path, last_modified_utc=ts_iso, order_index=idx))
                idx += 1

        step = 12 + entry_size
        if step <= 0:
            break
        pos += step

    return entries
