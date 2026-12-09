"""Testes unitários da ponte Python <-> scanner de memória RAM em Rust."""

from __future__ import annotations

import unittest

from unitsearch_core.collectors.memory_rust import convert_rust_findings


class TestRustMemoryBridge(unittest.TestCase):
    def test_convert_rust_findings(self) -> None:
        payload = {
            "findings": [
                {
                    "target": "Cheat Engine",
                    "domain": "cheat_injetor",
                    "category": "mem_assinatura_utf16",
                    "confidence": "definitiva",
                    "weight": 14,
                    "pid": 4321,
                    "process_name": "susp.exe",
                    "exe": r"C:\Temp\susp.exe",
                    "address": "0x7FF001230000",
                    "region_size": 65536,
                    "encoding": "utf16le",
                    "detail": "Assinatura 'speedhack-x86_64.dll' encontrada",
                    "dedup_key": "mem_sig:ce_speedhack:4321:susp.exe",
                },
                {
                    "target": "Memória RWX em Emulador (HD-Player.exe)",
                    "domain": "contextual",
                    "category": "mem_rwx_privada",
                    "confidence": "info",
                    "weight": 3,
                    "pid": 9000,
                    "process_name": "HD-Player.exe",
                    "exe": "",
                    "address": "0x0",
                    "region_size": 1048576,
                    "encoding": "rwx",
                    "detail": "RWX",
                    "dedup_key": "mem_rwx:hd-player.exe:9000",
                },
            ]
        }
        res = convert_rust_findings(payload)
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0].target, "Cheat Engine")
        self.assertTrue(res[0].active_now)
        self.assertEqual(res[0].collector, "memory_rust")
        self.assertEqual(res[0].extra["pid"], 4321)
        self.assertFalse(res[1].active_now)  # contextual não marca active_now


if __name__ == "__main__":
    unittest.main()
