"""Parser binário mínimo e somente leitura de hives Windows Registry (formato 'regf').

Projetado especificamente para ler Amcache.hve offline ou via Volume Shadow Copy (VSS)
sem dependências externas (como python-registry).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Iterator, Optional

from ..utils import filetime_to_iso

HBIN_BASE = 0x1000
INVALID_OFFSET = 0xFFFFFFFF


@dataclass
class HiveKey:
    name: str
    path: str
    offset: int
    timestamp_utc: Optional[str]
    num_subkeys: int
    subkeys_list_off: int
    num_values: int
    values_list_off: int


class RegfHive:
    """Leitor read-only com verificação estrita de limites para arquivos regf."""

    def __init__(self, data: bytes) -> None:
        if len(data) < HBIN_BASE + 0x20 or data[:4] != b"regf":
            raise ValueError("Arquivo não é um hive regf válido.")
        self._data = data
        self._len = len(data)
        self._root_off = struct.unpack_from("<I", data, 0x24)[0]

    @classmethod
    def from_file(cls, path: str, max_bytes: int = 256 * 1024 * 1024) -> "RegfHive":
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
        return cls(raw)

    def _cell_slice(self, rel_offset: int) -> Optional[memoryview]:
        if rel_offset == INVALID_OFFSET or rel_offset > self._len:
            return None
        abs_off = HBIN_BASE + rel_offset
        if abs_off + 4 > self._len:
            return None
        raw_sz = struct.unpack_from("<i", self._data, abs_off)[0]
        if raw_sz == 0:
            return None
        # Células alocadas têm tamanho negativo
        cell_sz = -raw_sz if raw_sz < 0 else raw_sz
        if cell_sz < 6 or abs_off + cell_sz > self._len:
            return None
        return memoryview(self._data)[abs_off + 4: abs_off + cell_sz]

    def _parse_nk(self, rel_offset: int, parent_path: str = "") -> Optional[HiveKey]:
        cell = self._cell_slice(rel_offset)
        if cell is None or len(cell) < 0x4C or bytes(cell[:2]) != b"nk":
            return None
        flags = struct.unpack_from("<H", cell, 0x02)[0]
        ft = struct.unpack_from("<Q", cell, 0x04)[0]
        num_subkeys = struct.unpack_from("<I", cell, 0x14)[0]
        subkeys_off = struct.unpack_from("<I", cell, 0x1C)[0]
        num_values = struct.unpack_from("<I", cell, 0x24)[0]
        values_off = struct.unpack_from("<I", cell, 0x28)[0]
        name_len = struct.unpack_from("<H", cell, 0x48)[0]
        if 0x4C + name_len > len(cell):
            return None
        raw_name = bytes(cell[0x4C: 0x4C + name_len])
        if flags & 0x0020:  # KEY_COMP_NAME (ASCII/Latin-1)
            name = raw_name.decode("latin-1", errors="replace")
        else:
            name = raw_name.decode("utf-16-le", errors="replace")
        full_path = f"{parent_path}\\{name}" if parent_path else name
        return HiveKey(
            name=name,
            path=full_path,
            offset=rel_offset,
            timestamp_utc=filetime_to_iso(ft),
            num_subkeys=num_subkeys,
            subkeys_list_off=subkeys_off,
            num_values=num_values,
            values_list_off=values_off,
        )

    def root(self) -> Optional[HiveKey]:
        return self._parse_nk(self._root_off, "")

    def _iter_subkey_offsets(self, list_off: int, depth: int = 0) -> Iterator[int]:
        if depth > 6 or list_off == INVALID_OFFSET:
            return
        cell = self._cell_slice(list_off)
        if cell is None or len(cell) < 4:
            return
        sig = bytes(cell[:2])
        count = struct.unpack_from("<H", cell, 2)[0]
        if sig in (b"lf", b"lh"):
            # Cada item: uint32 nk_offset + uint32 name_hint/hash (8 bytes)
            max_items = min(count, (len(cell) - 4) // 8)
            for i in range(max_items):
                yield struct.unpack_from("<I", cell, 4 + i * 8)[0]
        elif sig == b"li":
            max_items = min(count, (len(cell) - 4) // 4)
            for i in range(max_items):
                yield struct.unpack_from("<I", cell, 4 + i * 4)[0]
        elif sig == b"ri":
            max_items = min(count, (len(cell) - 4) // 4)
            for i in range(max_items):
                sub_list = struct.unpack_from("<I", cell, 4 + i * 4)[0]
                yield from self._iter_subkey_offsets(sub_list, depth + 1)

    def iter_subkeys(self, key: HiveKey) -> Iterator[HiveKey]:
        if key.num_subkeys == 0 or key.subkeys_list_off == INVALID_OFFSET:
            return
        seen: set[int] = set()
        for off in self._iter_subkey_offsets(key.subkeys_list_off):
            if off in seen:
                continue
            seen.add(off)
            sk = self._parse_nk(off, key.path)
            if sk is not None:
                yield sk

    def open_key(self, rel_path: str) -> Optional[HiveKey]:
        """Abre uma subchave a partir do root (ex.: 'InventoryApplicationFile')."""
        cur = self.root()
        if cur is None:
            return None
        parts = [p for p in rel_path.strip("\\").split("\\") if p]
        if parts and parts[0].lower() == cur.name.lower():
            parts = parts[1:]
        for part in parts:
            target_low = part.lower()
            found = None
            for sk in self.iter_subkeys(cur):
                if sk.name.lower() == target_low:
                    found = sk
                    break
            if found is None:
                return None
            cur = found
        return cur

    def read_values(self, key: HiveKey) -> dict[str, Any]:
        """Lê todos os valores (vk) de uma chave retornando dict {nome: valor}."""
        out: dict[str, Any] = {}
        if key.num_values == 0 or key.values_list_off == INVALID_OFFSET:
            return out
        vlist = self._cell_slice(key.values_list_off)
        if vlist is None:
            return out
        max_vals = min(key.num_values, len(vlist) // 4, 4096)
        for i in range(max_vals):
            vk_off = struct.unpack_from("<I", vlist, i * 4)[0]
            vk = self._cell_slice(vk_off)
            if vk is None or len(vk) < 0x14 or bytes(vk[:2]) != b"vk":
                continue
            name_len = struct.unpack_from("<H", vk, 0x02)[0]
            raw_data_len = struct.unpack_from("<I", vk, 0x04)[0]
            data_off = struct.unpack_from("<I", vk, 0x08)[0]
            data_type = struct.unpack_from("<I", vk, 0x0C)[0]
            flags = struct.unpack_from("<H", vk, 0x10)[0]

            if name_len == 0:
                val_name = "(Default)"
            elif 0x14 + name_len <= len(vk):
                rn = bytes(vk[0x14: 0x14 + name_len])
                val_name = rn.decode("latin-1" if (flags & 0x0001) else "utf-16-le", errors="replace")
            else:
                continue

            is_inline = bool(raw_data_len & 0x80000000)
            data_len = raw_data_len & 0x7FFFFFFF
            if is_inline:
                raw_val = struct.pack("<I", data_off)[: min(data_len, 4)]
            elif data_len == 0:
                raw_val = b""
            else:
                dcell = self._cell_slice(data_off)
                if dcell is None:
                    continue
                if data_len > len(dcell) and len(dcell) >= 2 and bytes(dcell[:2]) == b"db":
                    # Big-data block — pula valores gigantes não usados no Amcache
                    continue
                raw_val = bytes(dcell[: min(data_len, len(dcell))])

            if data_type in (1, 2):  # REG_SZ / REG_EXPAND_SZ
                out[val_name] = raw_val.decode("utf-16-le", errors="replace").rstrip("\x00")
            elif data_type == 4 and len(raw_val) >= 4:  # REG_DWORD
                out[val_name] = struct.unpack_from("<I", raw_val, 0)[0]
            elif data_type == 11 and len(raw_val) >= 8:  # REG_QWORD
                out[val_name] = struct.unpack_from("<Q", raw_val, 0)[0]
            elif data_type == 7:  # REG_MULTI_SZ
                out[val_name] = [s for s in raw_val.decode("utf-16-le", errors="replace").split("\x00") if s]
            else:
                out[val_name] = raw_val
        return out
