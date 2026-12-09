"""Funções utilitárias: conversão de datas forenses, ROT13, hashing, ADS e subprocesso seguro."""

from __future__ import annotations

import codecs
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from functools import lru_cache
from typing import Optional

from .models import (
    RECENCY_24H,
    RECENCY_30D,
    RECENCY_7D,
    RECENCY_ACTIVE,
    RECENCY_OLD,
    RECENCY_UNKNOWN,
)

# Diferença entre epoch FILETIME (1601-01-01) e Unix epoch (1970-01-01) em ticks de 100ns
_FILETIME_EPOCH_DIFF = 116444736000000000
_MIN_VALID_YEAR = 1998
_MAX_VALID_YEAR = 2100


def filetime_to_dt(ft: int) -> Optional[datetime]:
    """Converte Windows FILETIME (uint64 ticks de 100ns desde 1601 UTC) em datetime UTC."""
    if not ft or ft <= _FILETIME_EPOCH_DIFF:
        return None
    try:
        unix_sec = (ft - _FILETIME_EPOCH_DIFF) / 10_000_000.0
        dt = datetime.fromtimestamp(unix_sec, tz=timezone.utc)
        if _MIN_VALID_YEAR <= dt.year <= _MAX_VALID_YEAR:
            return dt
    except (OSError, OverflowError, ValueError):
        pass
    return None


def filetime_to_iso(ft: int) -> Optional[str]:
    """Converte FILETIME para string ISO-8601 UTC (ou None se inválido/fora de faixa)."""
    dt = filetime_to_dt(ft)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def unix_to_iso(ts: float) -> Optional[str]:
    """Converte timestamp Unix em ISO-8601 UTC."""
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        if _MIN_VALID_YEAR <= dt.year <= _MAX_VALID_YEAR:
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        pass
    return None


def webkit_time_to_iso(wt: int) -> Optional[str]:
    """Converte timestamp WebKit/Chromium (microssegundos desde 1601-01-01 UTC)."""
    if not wt or wt <= 0:
        return None
    return filetime_to_iso(wt * 10)


def parse_iso_utc(value: Optional[str]) -> Optional[datetime]:
    """Faz parse resiliente de uma string ISO-8601 retornando datetime UTC."""
    if not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def classify_recency(
    timestamp_utc: Optional[str],
    now_utc: Optional[datetime] = None,
    active_now: bool = False,
) -> str:
    """Classifica um timestamp UTC em bucket de recência."""
    if active_now:
        return RECENCY_ACTIVE
    dt = parse_iso_utc(timestamp_utc)
    if dt is None:
        return RECENCY_UNKNOWN
    ref = now_utc or datetime.now(timezone.utc)
    delta_hours = (ref - dt).total_seconds() / 3600.0
    if delta_hours < -24:
        return RECENCY_24H  # Timestamp futuro anômalo fica em destaque
    if delta_hours <= 24:
        return RECENCY_24H
    if delta_hours <= 24 * 7:
        return RECENCY_7D
    if delta_hours <= 24 * 30:
        return RECENCY_30D
    return RECENCY_OLD


def rot13(text: str) -> str:
    """Decodifica/codifica texto ROT13 (usado em UserAssist)."""
    return codecs.decode(text, "rot_13")


def normalize_device_path(path: str, device_map: dict[str, str]) -> str:
    """Converte \\Device\\HarddiskVolumeN\\... ou \\??\\C:\\... para C:\\..."""
    if not path:
        return ""
    p = path.strip().strip('"')
    low = p.lower()
    for prefix in ("\\??\\", "\\\\?\\"):
        if low.startswith(prefix):
            p = p[len(prefix):]
            low = p.lower()
    if low.startswith("\\systemroot\\"):
        windir = os.environ.get("WINDIR", r"C:\Windows")
        return windir + p[len("\\systemroot"):]
    if low.startswith("system32\\"):
        windir = os.environ.get("WINDIR", r"C:\Windows")
        return os.path.join(windir, p)
    for dev, letter in device_map.items():
        if low == dev or low.startswith(dev + "\\"):
            return letter + p[len(dev):]
    return p


@lru_cache(maxsize=2048)
def sha256_file(path: str, max_bytes: int = 128 * 1024 * 1024) -> Optional[str]:
    """Calcula SHA-256 de um arquivo com limite de tamanho e cache."""
    if not path:
        return None
    try:
        st = os.stat(path)
        if st.st_size > max_bytes or st.st_size < 0:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def is_hidden_or_system(path: str) -> tuple[bool, bool]:
    """Retorna (is_hidden, is_system) para um arquivo/diretório no Windows."""
    try:
        attrs = getattr(os.stat(path), "st_file_attributes", 0)
        return bool(attrs & 0x2), bool(attrs & 0x4)
    except OSError:
        return False, False


def read_zone_identifier(path: str) -> dict[str, str]:
    """Lê o Alternate Data Stream ':Zone.Identifier' de um arquivo (origem de download)."""
    if os.name != "nt" or not path:
        return {}
    ads_path = f"{path}:Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read(8192)
    except OSError:
        return {}
    result: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("["):
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k in ("ZoneId", "HostUrl", "ReferrerUrl", "AppZoneId") and v:
                result[k] = v
    return result


def get_self_exclusion_paths(extra_excludes: Optional[list[str]] = None) -> tuple[str, ...]:
    """Retorna prefixos normalizados do próprio UnitSearch para evitar auto-detecção."""
    paths: set[str] = set()
    try:
        if getattr(sys, "frozen", False):
            paths.add(os.path.abspath(sys.executable).lower())
        else:
            pkg_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            paths.add(pkg_dir.lower())
        if sys.argv and sys.argv[0]:
            paths.add(os.path.abspath(sys.argv[0]).lower())
    except Exception:
        pass
    for p in extra_excludes or []:
        if p:
            try:
                paths.add(os.path.abspath(p).lower())
            except Exception:
                paths.add(p.lower())
    return tuple(sorted(paths))


def is_self_path(path: str, self_paths: tuple[str, ...]) -> bool:
    """Verifica se um caminho pertence ao próprio scanner ou aos relatórios sendo gerados."""
    if not path:
        return False
    low = os.path.normpath(path).lower()
    base = os.path.basename(low)
    if base in (
        "rawsearcher.py", "rawsearcher.exe", "rawsearcher_gui.pyw",
        "rawsearcher_memscan.exe", "rawsearcher.spec",
        "unitsearch.py", "unitsearch.exe", "unitsearch_memscan.exe", "unitsearch.spec",
    ):
        return True
    for sp in self_paths:
        sp_norm = os.path.normpath(sp).lower()
        if low == sp_norm or low.startswith(sp_norm + "\\"):
            return True
    return False


def run_subprocess_safe(
    cmd: list[str],
    timeout: int = 25,
    max_output_bytes: int = 32 * 1024 * 1024,
) -> tuple[int, str, str]:
    """Executa comando nativo somente leitura sem abrir janela e com timeout."""
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=flags,
            check=False,
        )
        out_b = proc.stdout[:max_output_bytes]
        err_b = proc.stderr[:262144]
        try:
            stdout = out_b.decode("utf-8")
        except UnicodeDecodeError:
            stdout = out_b.decode("cp1252", errors="replace")
        try:
            stderr = err_b.decode("utf-8")
        except UnicodeDecodeError:
            stderr = err_b.decode("cp1252", errors="replace")
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout ({timeout}s)"
    except OSError as exc:
        return -2, "", str(exc)


def copy_sqlite_to_temp(src_path: str, temp_dir: str, prefix: str = "db") -> Optional[str]:
    """Copia banco SQLite (e -wal/-shm se existirem) para diretório temporário read-only."""
    if not os.path.isfile(src_path):
        return None
    dst = os.path.join(temp_dir, f"{prefix}_{os.path.basename(src_path)}")
    try:
        shutil.copy2(src_path, dst)
        for suffix in ("-wal", "-shm"):
            side = src_path + suffix
            if os.path.isfile(side):
                try:
                    shutil.copy2(side, dst + suffix)
                except OSError:
                    pass
        return dst
    except OSError:
        # Fallback: leitura binária direta (útil quando shutil.copy2 falha em metadata/lock leve)
        try:
            with open(src_path, "rb") as rf, open(dst, "wb") as wf:
                shutil.copyfileobj(rf, wf, length=1024 * 1024)
            return dst
        except OSError:
            return None


def make_temp_dir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="unitsearch_")


def format_duration_human(seconds: float) -> str:
    """Formata segundos em string legível (ex.: 2d 04h 15m)."""
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}h {mins:02d}m"
    if hours > 0:
        return f"{hours}h {mins:02d}m {secs:02d}s"
    if mins > 0:
        return f"{mins}m {secs:02d}s"
    return f"{secs}s"
