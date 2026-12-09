"""Parser binário de arquivos Windows Prefetch (.pf) v23/v26/v30/v31 + MAM Win10/11."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from ..utils import filetime_to_iso
from ..win32_api import decompress_xpress_huff


@dataclass
class PrefetchData:
    version: int
    executable_name: str
    prefetch_hash: str
    run_count: int
    last_run_times_utc: list[str] = field(default_factory=list)
    referenced_files: list[str] = field(default_factory=list)
    compressed: bool = False


def decompress_mam(raw: bytes) -> tuple[Optional[bytes], bool]:
    """Descomprime arquivos .pf compactados com MAM\\x04 (Win10/11 XPRESS Huffman)."""
    if len(raw) < 8:
        return None, False
    if raw[:3] == b"MAM":
        uncomp_size = struct.unpack_from("<I", raw, 4)[0]
        if raw[3:4] == b"\x84" and len(raw) >= 12:
            # MAM com checksum de 4 bytes
            payload = raw[12:]
        else:
            payload = raw[8:]
        decompressed = decompress_xpress_huff(payload, uncomp_size)
        return decompressed, True
    return raw, False


def parse_prefetch_bytes(raw: bytes) -> Optional[PrefetchData]:
    """Faz parse de um buffer .pf (comprimido MAM ou SCCA descomprimido)."""
    data, was_compressed = decompress_mam(raw)
    if not data or len(data) < 0x90:
        return None

    version = struct.unpack_from("<I", data, 0)[0]
    sig = data[4:8]
    if sig != b"SCCA":
        return None

    # Nome do executável: UTF-16LE, 60 bytes a partir do offset 0x10 (16)
    exe_raw = data[0x10:0x4C]
    exe_name = exe_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
    pf_hash = f"{struct.unpack_from('<I', data, 0x4C)[0]:08X}"

    # Offsets da seção File Information (0x54)
    file_metrics_off = struct.unpack_from("<I", data, 0x54)[0]
    fn_strings_off = struct.unpack_from("<I", data, 0x64)[0]
    fn_strings_size = struct.unpack_from("<I", data, 0x68)[0]

    last_runs: list[str] = []
    run_count = 0

    if version == 23 and len(data) >= 0x9C:
        # Windows Vista / 7
        ft = struct.unpack_from("<Q", data, 0x80)[0]
        iso = filetime_to_iso(ft)
        if iso:
            last_runs.append(iso)
        rc = struct.unpack_from("<I", data, 0x98)[0]
        if 0 <= rc <= 10_000_000:
            run_count = rc
    elif version in (26, 30, 31) and len(data) >= 0xD4:
        # Windows 8.1 (26), Windows 10/11 (30), Windows 11 24H2+/26H2 (31)
        # Até 8 timestamps FILETIME a partir de 0x80
        for i in range(8):
            ft = struct.unpack_from("<Q", data, 0x80 + i * 8)[0]
            iso = filetime_to_iso(ft)
            if iso:
                last_runs.append(iso)
        # run_count varia entre 0xD0 (v26 / v30 rev1 / file_metrics_off == 0x130) e 0xC8 (v30 rev2 1903+ / v31)
        rc_offset = 0xC8 if (version in (30, 31) and file_metrics_off == 0x128) else 0xD0
        if version == 31 and file_metrics_off != 0x130:
            rc_offset = 0xC8
        if rc_offset + 4 <= len(data):
            rc = struct.unpack_from("<I", data, rc_offset)[0]
            if 0 <= rc <= 10_000_000:
                run_count = rc
            elif rc_offset == 0xC8 and 0xD4 <= len(data):
                rc2 = struct.unpack_from("<I", data, 0xD0)[0]
                if 0 <= rc2 <= 10_000_000:
                    run_count = rc2
    elif version == 17 and len(data) >= 0x94:
        # XP legado
        ft = struct.unpack_from("<Q", data, 0x78)[0]
        iso = filetime_to_iso(ft)
        if iso:
            last_runs.append(iso)
        run_count = struct.unpack_from("<I", data, 0x90)[0]

    # Strings de arquivos/DLLs referenciados (UTF-16LE separadas por \x00)
    referenced: list[str] = []
    if (
        0 < fn_strings_off < len(data)
        and fn_strings_size > 0
        and fn_strings_off + fn_strings_size <= len(data)
        and fn_strings_size <= 16 * 1024 * 1024
    ):
        blob = data[fn_strings_off: fn_strings_off + fn_strings_size]
        text = blob.decode("utf-16-le", errors="replace")
        for item in text.split("\x00"):
            item = item.strip()
            if item:
                referenced.append(item)

    # Deduplica e ordena timestamps (mais recente primeiro)
    last_runs = sorted(set(last_runs), reverse=True)

    return PrefetchData(
        version=version,
        executable_name=exe_name,
        prefetch_hash=pf_hash,
        run_count=run_count,
        last_run_times_utc=last_runs,
        referenced_files=referenced,
        compressed=was_compressed,
    )


def parse_prefetch_file(path: str) -> Optional[PrefetchData]:
    """Lê e faz parse de um arquivo .pf em disco."""
    try:
        with open(path, "rb") as f:
            raw = f.read(16 * 1024 * 1024)
        return parse_prefetch_bytes(raw)
    except OSError:
        return None
