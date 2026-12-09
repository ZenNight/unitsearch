"""Testes unitários dos parsers binários forenses (fixtures sintéticas)."""

from __future__ import annotations

import struct
import unittest
from datetime import datetime, timezone

from unitsearch_core.parsers.lnk_jumplist import (
    HAS_ARGUMENTS,
    HAS_LINK_INFO,
    IS_UNICODE,
    LNK_MAGIC,
    extract_jumplist_lnks_bytes,
    parse_lnk_bytes,
)
from unitsearch_core.parsers.pe_info import detect_renamed_binary
from unitsearch_core.parsers.prefetch_pf import parse_prefetch_bytes
from unitsearch_core.parsers.recycle_bin import parse_recycle_i_bytes
from unitsearch_core.parsers.regf_hive import RegfHive
from unitsearch_core.parsers.shellbags import BEEF0004_SIG, parse_shell_item_name
from unitsearch_core.parsers.shimcache import parse_shimcache_win10
from unitsearch_core.parsers.userassist import parse_userassist_value
from unitsearch_core.utils import rot13

_FILETIME_EPOCH_DIFF = 116444736000000000


def _dt_to_filetime(year: int, month: int, day: int, hour: int = 12) -> int:
    dt = datetime(year, month, day, hour, 0, 0, tzinfo=timezone.utc)
    return int(dt.timestamp() * 10_000_000) + _FILETIME_EPOCH_DIFF


class TestPrefetchParser(unittest.TestCase):
    def test_parse_uncompressed_v30(self) -> None:
        buf = bytearray(0x300)
        struct.pack_into("<I", buf, 0x00, 30)  # version 30 (Win10/11)
        buf[0x04:0x08] = b"SCCA"
        exe_u16 = "HD-PLAYER.EXE".encode("utf-16-le")
        buf[0x10: 0x10 + len(exe_u16)] = exe_u16
        struct.pack_into("<I", buf, 0x4C, 0xDEADBEEF)
        struct.pack_into("<I", buf, 0x54, 0x128)  # file_metrics_off (Win10 1903+ -> rc at 0xC8)

        refs = "\\VOLUME{1}\\PROGRAM FILES\\BLUESTACKS_NXT\\HD-PLAYER.EXE\x00\\VOLUME{1}\\PROGRAM FILES\\BLUESTACKS_NXT\\BSTKRT.DLL\x00".encode("utf-16-le")
        refs_off = 0x140
        buf[refs_off: refs_off + len(refs)] = refs
        struct.pack_into("<I", buf, 0x64, refs_off)
        struct.pack_into("<I", buf, 0x68, len(refs))

        ft1 = _dt_to_filetime(2026, 12, 8, 22)
        ft2 = _dt_to_filetime(2026, 12, 7, 15)
        struct.pack_into("<Q", buf, 0x80, ft1)
        struct.pack_into("<Q", buf, 0x88, ft2)
        struct.pack_into("<I", buf, 0xC8, 17)

        parsed = parse_prefetch_bytes(bytes(buf))
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.version, 30)
        self.assertEqual(parsed.executable_name, "HD-PLAYER.EXE")
        self.assertEqual(parsed.prefetch_hash, "DEADBEEF")
        self.assertEqual(parsed.run_count, 17)
        self.assertEqual(len(parsed.last_run_times_utc), 2)
        self.assertEqual(parsed.last_run_times_utc[0], "2026-12-08T22:00:00Z")
        self.assertTrue(any("BSTKRT.DLL" in rf for rf in parsed.referenced_files))

    def test_corrupted_prefetch_returns_none(self) -> None:
        self.assertIsNone(parse_prefetch_bytes(b"BAD!123456"))
        self.assertIsNone(parse_prefetch_bytes(b"MAM\x04\xff\xff\xff\x7f" + b"\x00" * 16))


class TestShimCacheParser(unittest.TestCase):
    def test_parse_win10_10ts(self) -> None:
        header = bytearray(0x30)
        struct.pack_into("<I", header, 0, 0x30)

        def _make_entry(path: str, ft: int) -> bytes:
            pb = path.encode("utf-16-le")
            body = struct.pack("<H", len(pb)) + pb + struct.pack("<Q", ft) + b"\x00\x00\x00\x00"
            return b"10ts" + b"\x00\x00\x00\x00" + struct.pack("<I", len(body)) + body

        ft_a = _dt_to_filetime(2026, 12, 5, 10)
        ft_b = _dt_to_filetime(2026, 12, 8, 20)
        blob = bytes(header) + _make_entry(r"\??\C:\LDPlayer\dnplayer.exe", ft_a) + _make_entry(r"C:\SmartGaGa\ProjectTitan.exe", ft_b)
        entries = parse_shimcache_win10(blob)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].path, r"C:\LDPlayer\dnplayer.exe")
        self.assertEqual(entries[0].last_modified_utc, "2026-12-05T10:00:00Z")
        self.assertEqual(entries[1].path, r"C:\SmartGaGa\ProjectTitan.exe")

    def test_truncated_shimcache_safe(self) -> None:
        blob = b"\x30\x00\x00\x00" + b"\x00" * 0x2C + b"10ts\x00\x00\x00\x00\xff\xff\x00\x00"
        self.assertEqual(parse_shimcache_win10(blob), [])


class TestUserAssistParser(unittest.TestCase):
    def test_rot13_and_72byte_struct(self) -> None:
        decoded_raw = r"{374DE290-123F-4565-9164-39C4925E467B}\BlueStacksInstaller.exe"
        encoded = rot13(decoded_raw)
        data = bytearray(72)
        struct.pack_into("<I", data, 4, 9)  # run_count
        struct.pack_into("<I", data, 8, 12)  # focus_count
        struct.pack_into("<I", data, 12, 45000)  # focus_time_ms
        struct.pack_into("<Q", data, 60, _dt_to_filetime(2026, 12, 8, 18))

        ua = parse_userassist_value(encoded, bytes(data))
        self.assertIsNotNone(ua)
        assert ua is not None
        self.assertEqual(ua.resolved_path, r"%USERPROFILE%\Downloads\BlueStacksInstaller.exe")
        self.assertEqual(ua.run_count, 9)
        self.assertEqual(ua.focus_time_ms, 45000)
        self.assertEqual(ua.last_run_utc, "2026-12-08T18:00:00Z")


class TestRecycleBinParser(unittest.TestCase):
    def test_v1_and_v2(self) -> None:
        ft = _dt_to_filetime(2026, 12, 8, 21)
        path_s = r"C:\Users\Player\Downloads\Painel_FF_VIP.exe"
        # v2 (Win10/11)
        pb = (path_s + "\x00").encode("utf-16-le")
        v2 = struct.pack("<QQQI", 2, 1234567, ft, len(path_s) + 1) + pb
        r2 = parse_recycle_i_bytes(v2)
        self.assertIsNotNone(r2)
        assert r2 is not None
        self.assertEqual(r2.original_path, path_s)
        self.assertEqual(r2.original_size, 1234567)
        self.assertEqual(r2.deleted_utc, "2026-12-08T21:00:00Z")

        # v1 (Win7/8)
        v1_path = path_s.encode("utf-16-le").ljust(520, b"\x00")
        v1 = struct.pack("<QQQ", 1, 999, ft) + v1_path
        r1 = parse_recycle_i_bytes(v1)
        self.assertIsNotNone(r1)
        assert r1 is not None
        self.assertEqual(r1.original_path, path_s)


class TestLnkAndJumpListParser(unittest.TestCase):
    def _build_lnk(self, target_path: str, args: str = "") -> bytes:
        flags = HAS_LINK_INFO | IS_UNICODE | (HAS_ARGUMENTS if args else 0)
        hdr = bytearray(0x4C)
        hdr[0:20] = LNK_MAGIC
        struct.pack_into("<I", hdr, 0x14, flags)
        ft = _dt_to_filetime(2026, 12, 8, 19)
        struct.pack_into("<QQQ", hdr, 0x1C, ft, ft, ft)

        # LinkInfo (header 0x1C + ANSI LocalBasePath)
        path_bytes = target_path.encode("cp1252") + b"\x00"
        li_hdr_size = 0x1C
        local_base_off = li_hdr_size
        common_suffix_off = local_base_off + len(path_bytes)
        li_size = common_suffix_off + 1
        li = struct.pack("<IIIIIII", li_size, li_hdr_size, 0x1, 0, local_base_off, 0, common_suffix_off)
        li += path_bytes + b"\x00"

        sd = b""
        if args:
            sd += struct.pack("<H", len(args)) + args.encode("utf-16-le")
        return bytes(hdr) + li + sd

    def test_parse_lnk_and_jumplist(self) -> None:
        lnk_raw = self._build_lnk(r"C:\Program Files\BlueStacks_nxt\HD-Player.exe", "--instance Pie64")
        parsed = parse_lnk_bytes(lnk_raw)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.target_path, r"C:\Program Files\BlueStacks_nxt\HD-Player.exe")
        self.assertEqual(parsed.arguments, "--instance Pie64")
        self.assertEqual(parsed.access_utc, "2026-12-08T19:00:00Z")

        # Embutido em stream tipo JumpList
        jl_blob = b"\x00" * 64 + lnk_raw + b"\xff" * 32
        found = extract_jumplist_lnks_bytes(jl_blob)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].target_path, r"C:\Program Files\BlueStacks_nxt\HD-Player.exe")


class TestShellBagsParser(unittest.TestCase):
    def test_beef0004_extension_name(self) -> None:
        # Item tipo 0x31 com bloco BEEF0004 versão 9
        name_u16 = "SmartGaGa_FreeFire\x00".encode("utf-16-le")
        ext_body = bytearray(0x2E + len(name_u16))
        struct.pack_into("<H", ext_body, 0, len(ext_body))
        struct.pack_into("<H", ext_body, 2, 9)  # version 9
        ext_body[4:8] = BEEF0004_SIG
        ext_body[0x2E: 0x2E + len(name_u16)] = name_u16

        item = bytearray(0x18)
        item[2] = 0x31
        item[0x0E:0x17] = b"SMARTG~1\x00"
        item.extend(ext_body)
        struct.pack_into("<H", item, 0, len(item))
        self.assertEqual(parse_shell_item_name(bytes(item)), "SmartGaGa_FreeFire")


class TestRegfHiveParser(unittest.TestCase):
    def test_minimal_amcache_regf(self) -> None:
        # Constrói um hive regf sintético mínimo: Root -> InventoryApplicationFile -> Entry1 (LowerCaseLongPath, Publisher)
        buf = bytearray(0x2000)
        buf[0:4] = b"regf"
        hbin_start = 0x1000
        buf[hbin_start: hbin_start + 4] = b"hbin"

        cursor = 0x20  # relativo a 0x1000

        def _alloc(payload: bytes) -> int:
            nonlocal cursor
            total = (4 + len(payload) + 7) & ~7
            rel = cursor
            struct.pack_into("<i", buf, hbin_start + rel, -total)
            buf[hbin_start + rel + 4: hbin_start + rel + 4 + len(payload)] = payload
            cursor += total
            return rel

        def _make_vk(name: str, val_str: str) -> int:
            val_b = (val_str + "\x00").encode("utf-16-le")
            d_off = _alloc(val_b)
            nb = name.encode("latin-1")
            vk = bytearray(0x14 + len(nb))
            vk[0:2] = b"vk"
            struct.pack_into("<H", vk, 0x02, len(nb))
            struct.pack_into("<I", vk, 0x04, len(val_b))
            struct.pack_into("<I", vk, 0x08, d_off)
            struct.pack_into("<I", vk, 0x0C, 1)  # REG_SZ
            struct.pack_into("<H", vk, 0x10, 0x0001)  # ASCII name
            vk[0x14:] = nb
            return _alloc(bytes(vk))

        def _make_nk(name: str, sub_offs: list[int], vk_offs: list[int]) -> int:
            sub_list_off = 0xFFFFFFFF
            if sub_offs:
                lf = bytearray(4 + 8 * len(sub_offs))
                lf[0:2] = b"lh"
                struct.pack_into("<H", lf, 2, len(sub_offs))
                for idx, so in enumerate(sub_offs):
                    struct.pack_into("<II", lf, 4 + idx * 8, so, 0)
                sub_list_off = _alloc(bytes(lf))

            val_list_off = 0xFFFFFFFF
            if vk_offs:
                vl = b"".join(struct.pack("<I", vo) for vo in vk_offs)
                val_list_off = _alloc(vl)

            nb = name.encode("latin-1")
            nk = bytearray(0x4C + len(nb))
            nk[0:2] = b"nk"
            struct.pack_into("<H", nk, 0x02, 0x0020)  # KEY_COMP_NAME
            struct.pack_into("<Q", nk, 0x04, _dt_to_filetime(2026, 12, 8, 16))
            struct.pack_into("<I", nk, 0x14, len(sub_offs))
            struct.pack_into("<I", nk, 0x1C, sub_list_off)
            struct.pack_into("<I", nk, 0x24, len(vk_offs))
            struct.pack_into("<I", nk, 0x28, val_list_off)
            struct.pack_into("<H", nk, 0x48, len(nb))
            nk[0x4C:] = nb
            return _alloc(bytes(nk))

        vk1 = _make_vk("LowerCaseLongPath", r"c:\program files\bluestacks_nxt\hd-player.exe")
        vk2 = _make_vk("Publisher", "BlueStack Systems, Inc.")
        entry_nk = _make_nk("00001234", [], [vk1, vk2])
        iaf_nk = _make_nk("InventoryApplicationFile", [entry_nk], [])
        root_nk = _make_nk("Root", [iaf_nk], [])
        struct.pack_into("<I", buf, 0x24, root_nk)

        hive = RegfHive(bytes(buf))
        iaf = hive.open_key(r"Root\InventoryApplicationFile")
        self.assertIsNotNone(iaf)
        assert iaf is not None
        subs = list(hive.iter_subkeys(iaf))
        self.assertEqual(len(subs), 1)
        vals = hive.read_values(subs[0])
        self.assertEqual(vals["LowerCaseLongPath"], r"c:\program files\bluestacks_nxt\hd-player.exe")
        self.assertEqual(vals["Publisher"], "BlueStack Systems, Inc.")
        self.assertEqual(subs[0].timestamp_utc, "2026-12-08T16:00:00Z")


class TestPeRenameDetector(unittest.TestCase):
    def test_renamed_emulator_detected(self) -> None:
        pe = {"OriginalFilename": "HD-Player.exe", "ProductName": "BlueStacks", "CompanyName": "BlueStack Systems"}
        res = detect_renamed_binary(r"C:\Users\Player\Downloads\discord_helper.exe", pe)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res["original_filename"], "HD-Player.exe")

    def test_normal_binary_not_flagged(self) -> None:
        pe = {"OriginalFilename": "HD-Player.exe", "ProductName": "BlueStacks"}
        self.assertIsNone(detect_renamed_binary(r"C:\Program Files\BlueStacks_nxt\HD-Player.exe", pe))
        self.assertIsNone(detect_renamed_binary(r"C:\Users\Player\Downloads\HD-Player (1).exe", pe))
        # Benign stub (Electron/Setup)
        self.assertIsNone(detect_renamed_binary(r"C:\Apps\MyApp.exe", {"OriginalFilename": "electron.exe"}))


if __name__ == "__main__":
    unittest.main()
