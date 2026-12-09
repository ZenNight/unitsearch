"""Parser de Shell Items usados em Windows ShellBags (BagMRU)."""

from __future__ import annotations

import struct
from typing import Optional

BEEF0004_SIG = b"\x04\x00\xef\xbe"


def parse_shell_item_name(item: bytes) -> Optional[str]:
    """Extrai o nome legível (pasta/volume/arquivo) de um Shell Item binário de BagMRU."""
    if not item or len(item) < 4:
        return None

    item_type = item[2]

    # Drive / Volume (ex.: 0x2F -> "C:\\")
    if (item_type & 0x70) == 0x20 and len(item) >= 6:
        raw = item[3:]
        end = raw.find(b"\x00")
        if end > 0:
            txt = raw[:end].decode("ascii", errors="ignore").strip()
            if len(txt) >= 2 and txt[1] == ":" and txt[0].isalpha():
                return txt.rstrip("\\") + "\\"

    # File / Directory Entry Shell Item (0x31, 0x32, 0x35, 0x36, 0x3A, etc.)
    if (item_type & 0x70) == 0x30 or BEEF0004_SIG in item:
        # 1. Tenta bloco de extensão 0xBEEF0004 (nome longo UTF-16LE — WinXP/7/10/11)
        sig_idx = item.find(BEEF0004_SIG)
        if sig_idx >= 4 and sig_idx + 4 < len(item):
            ext_start = sig_idx - 4
            ext_size = struct.unpack_from("<H", item, ext_start)[0]
            ext_ver = struct.unpack_from("<H", item, ext_start + 2)[0]
            ext_end = min(ext_start + ext_size, len(item)) if ext_size >= 16 else len(item)

            # Offset do nome Unicode depende da versão do bloco BEEF0004
            name_off_map = {
                3: 0x14,
                7: 0x26,
                8: 0x2A,
                9: 0x2E,
            }
            rel_off = name_off_map.get(ext_ver)
            if rel_off is not None and ext_start + rel_off + 2 <= ext_end:
                # Versões >= 7 têm localized_name_len opcional — testa leitura UTF-16LE limpa
                cand = _read_utf16_z(item, ext_start + rel_off, ext_end)
                if _looks_like_folder_name(cand):
                    return cand

            # Fallback robusto dentro do bloco BEEF0004: maior string UTF-16LE imprimível
            best = _extract_best_utf16(item[sig_idx + 4: ext_end])
            if _looks_like_folder_name(best):
                return best

        # 2. Fallback: nome curto ASCII/Unicode a partir de offset 0x0E
        if len(item) > 0x10 and (item_type & 0x70) == 0x30:
            is_unicode = bool(item_type & 0x04)
            if is_unicode:
                cand = _read_utf16_z(item, 0x0E, len(item))
            else:
                end = item.find(b"\x00", 0x0E)
                end = end if end > 0x0E else len(item)
                cand = item[0x0E:end].decode("cp1252", errors="ignore").strip()
            if _looks_like_folder_name(cand):
                return cand

    # 3. Fallback para MTP / Network / URI / Zip items contendo UTF-16LE legível
    best = _extract_best_utf16(item[4:])
    if best and len(best) >= 3 and _looks_like_folder_name(best):
        return best
    return None


def _read_utf16_z(data: bytes, offset: int, limit: int) -> str:
    pos = offset
    while pos + 2 <= limit:
        if data[pos] == 0 and data[pos + 1] == 0:
            break
        pos += 2
    return data[offset:pos].decode("utf-16-le", errors="ignore").strip()


def _extract_best_utf16(blob: bytes) -> str:
    best = ""
    n = len(blob)
    for align in (0, 1):
        cur: list[str] = []
        pos = align
        while pos + 2 <= n:
            ch = struct.unpack_from("<H", blob, pos)[0]
            pos += 2
            if 0x20 <= ch <= 0x7E or (0xC0 <= ch <= 0x024F):
                cur.append(chr(ch))
            else:
                if len(cur) > len(best):
                    best = "".join(cur).strip()
                cur = []
        if len(cur) > len(best):
            best = "".join(cur).strip()
    return best


def _looks_like_folder_name(text: str) -> bool:
    if not text or len(text) > 260:
        return False
    if any(ord(c) < 0x20 for c in text):
        return False
    # Evita ruído binário puro sem letras/dígitos
    return any(c.isalnum() for c in text)
