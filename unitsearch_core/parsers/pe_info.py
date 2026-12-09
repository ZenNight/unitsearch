"""Leitor de cabeçalho PE + VS_VERSION_INFO e detector de executável renomeado."""

from __future__ import annotations

import os
import re
import struct
from typing import Any, Optional

from ..utils import unix_to_iso
from ..win32_api import get_file_version_info

# Sufixos legítimos de instaladores/cópias baixadas (ex.: "setup (1).exe", "app_v2.exe")
_COPY_SUFFIX_RE = re.compile(r"(?:\s*\(\d+\)|\s*-\s*copy|\s*-\s*copia|_x(?:64|86)|-x(?:64|86))$", re.IGNORECASE)

# Pares legítimos comuns onde OriginalFilename difere do nome em disco
_BENIGN_ORIG_NAMES: frozenset[str] = frozenset({
    "setup.exe", "installer.exe", "updater.exe", "update.exe", "stub.exe",
    "electron.exe", "nw.exe", "chrome.exe", "msedge.exe", "python.exe",
    "pythonw.exe", "dotnet.exe", "apphost.exe", "singlefilehost.exe",
    "squirrel.exe", "7z.sfx", "7zs.sfx", "7zsd.sfx", "winrar.exe",
    "default.sfx", "uninst.exe", "uninstall.exe", "launcher.exe",
    "run.exe", "app.exe", "main.exe", "bootstrapper.exe", "vc_redist.exe",
    "conhost.exe", "svchost.exe", "rundll32.exe", "msiexec.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "javaw.exe", "java.exe",
    "node.exe", "git.exe", "curl.exe",
})


def read_pe_header_basic(path: str) -> dict[str, Any]:
    """Lê rapidamente cabeçalho MZ/PE (arquitetura, TimeDateStamp, is_dll)."""
    try:
        with open(path, "rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return {}
            pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_off < 64 or pe_off > 4 * 1024 * 1024:
                return {}
            f.seek(pe_off)
            hdr = f.read(24)
            if len(hdr) < 24 or hdr[:4] != b"PE\x00\x00":
                return {}
            machine, _n_sec, ts_unix, _p_sym, _n_sym, _opt_sz, chars = struct.unpack_from("<HHIIIHH", hdr, 4)
            arch = {0x8664: "x64", 0x014C: "x86", 0xAA64: "arm64"}.get(machine, f"0x{machine:04X}")
            return {
                "arch": arch,
                "compile_time_utc": unix_to_iso(ts_unix) if ts_unix > 946684800 else None,
                "is_dll": bool(chars & 0x2000),
            }
    except OSError:
        return {}


def inspect_pe(path: str) -> dict[str, str]:
    """Retorna metadados combinados VS_VERSION_INFO (+ compile_time/arch quando disponíveis)."""
    info = get_file_version_info(path)
    basic = read_pe_header_basic(path)
    if basic:
        if basic.get("arch"):
            info.setdefault("Arch", str(basic["arch"]))
        if basic.get("compile_time_utc"):
            info.setdefault("CompileTimeUTC", str(basic["compile_time_utc"]))
    return info


def _normalize_stem(filename: str) -> str:
    base = os.path.basename(filename.strip().strip('"')).lower()
    stem, _ext = os.path.splitext(base)
    stem = _COPY_SUFFIX_RE.sub("", stem).strip()
    return stem


def detect_renamed_binary(
    disk_path: str,
    pe_info: dict[str, str],
) -> Optional[dict[str, str]]:
    """Detecta se o executável em disco foi renomeado em relação ao OriginalFilename do PE.

    Retorna None se compatível ou se OriginalFilename for um stub genérico benigno.
    """
    if not disk_path or not pe_info:
        return None
    orig_raw = (pe_info.get("OriginalFilename") or "").strip()
    if not orig_raw:
        return None

    disk_base = os.path.basename(disk_path).lower()
    orig_base = os.path.basename(orig_raw).lower()

    # Ignora quando OriginalFilename não tem extensão .exe/.dll/.sys ou tem .mui
    if orig_base.endswith(".mui"):
        orig_base = orig_base[:-4]
    if not orig_base.endswith((".exe", ".dll", ".sys")):
        return None

    if disk_base == orig_base:
        return None

    disk_stem = _normalize_stem(disk_base)
    orig_stem = _normalize_stem(orig_base)
    if not disk_stem or not orig_stem:
        return None
    if disk_stem == orig_stem:
        return None
    # Tolera versões como "cheatengine-x86_64" vs "cheatengine" ou "hd-player_5.2" vs "hd-player"
    if disk_stem.startswith(orig_stem) or orig_stem.startswith(disk_stem):
        return None

    if orig_base in _BENIGN_ORIG_NAMES:
        return None

    return {
        "disk_name": os.path.basename(disk_path),
        "original_filename": orig_raw,
        "product_name": pe_info.get("ProductName", ""),
        "company_name": pe_info.get("CompanyName", ""),
    }
