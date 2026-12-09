"""Testes de precisão de assinaturas: zero falsos positivos, desambiguação e perfil Free Fire."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from unitsearch_core.signatures import load_signatures


class TestSignaturePrecision(unittest.TestCase):
    def setUp(self) -> None:
        self.db_ff = load_signatures(profile="freefire")
        self.db_gen = load_signatures(profile="generico")

    def test_no_false_positives_on_known_tricky_names(self) -> None:
        benign_paths = [
            r"C:\Dev\memusage.dll",
            r"C:\Dev\libmemutil.dll",
            r"C:\Apps\Samsung\knox_client.exe",
            r"C:\Games\Equinox\equinox.exe",
            r"C:\Games\Marvel Rivals\NetEase\MarvelRivals.exe",
            r"C:\Games\Naraka Bladepoint\NetEase\naraka.exe",
            r"C:\Games\Once Human\NetEase\once_human.exe",
            r"C:\Music\mumu_lullaby.mp3",
            r"C:\Apps\substk\libstk.dll",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Repositorios\unitsearch\rawsearcher.py",
            r"C:\Users\User\Documents\relatorio_rawsearcher_PC.html",
            r"C:\Repositorios\unitsearch\unitsearch.py",
            r"C:\Users\User\Documents\relatorio_unitsearch_PC.html",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Users\User\Desktop\painel_financeiro.xlsx",
            r"C:\Users\User\Desktop\bypass_valve_diagram.pdf",
            r"C:\Program Files\dotnet\packs\Microsoft.NETCore.App.Runtime.Mono.android-x86",
            r"C:\ProgramData\Microsoft\VisualStudio\Packages\Microsoft.Android.Runtime.Mono.37.android-x86.37.2.31",
            r"C:\Users\User\AppData\Local\Temp\abc\Microsoft.AOT.Cross.net11.android-x86.11.0.1",
        ]
        for p in benign_paths:
            with self.subTest(path=p):
                hits = self.db_ff.match_path(p)
                self.assertEqual(hits, [], f"Falso positivo inesperado para {p}: {[h.rule.name for h in hits]}")
        # Texto de MSI do Visual Studio / .NET MAUI
        self.assertEqual(
            self.db_ff.match_text("Microsoft.NETCore.App.Runtime.Mono.android-x86 (x64)"),
            [],
        )
        # Linha de comando de app legítimo mencionando prosa "android emulator"
        self.assertEqual(
            self.db_ff.match_cmdline('claude.exe --title "debug android emulator bug"'),
            [],
        )

    def test_msi_vs_bluestacks_disambiguation(self) -> None:
        msi_hits = self.db_ff.match_path(r"C:\Program Files\BlueStacks_msi5\HD-Player.exe")
        self.assertEqual([h.rule.name for h in msi_hits], ["MSI App Player"])

        bs_hits = self.db_ff.match_path(r"C:\Program Files\BlueStacks_nxt\HD-Player.exe")
        self.assertEqual([h.rule.name for h in bs_hits], ["BlueStacks"])

    def test_emulators_and_smartgaga_detected(self) -> None:
        cases = [
            (r"C:\Program Files (x86)\SmartGaGa\ProjectTitan\Engine\ProjectTitan.exe", "SmartGaGa (ProjectTitan)"),
            (r"C:\LDPlayer\LDPlayer9\dnplayer.exe", "LDPlayer"),
            (r"C:\Program Files (x86)\Nox\bin\Nox.exe", "NoxPlayer"),
            (r"C:\Program Files\Microvirt\MEmu\MEmu.exe", "MEmu Play"),
            (r"C:\Program Files\TxGameAssistant\AppMarket\AppMarket.exe", "GameLoop (Tencent)"),
            (r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\MuMuPlayer.exe", "MuMu Player (NetEase)"),
            (r"C:\Tools\scrcpy-win64\scrcpy.exe", "scrcpy / QtScrcpy"),
            (r"C:\Tools\Cheat Engine 7.5\cheatengine-x86_64.exe", "Cheat Engine"),
            (r"C:\Tools\AutoHotkey\AutoHotkey64.exe", "AutoHotkey / AutoIt"),
        ]
        for path, expected in cases:
            with self.subTest(path=path):
                hits = self.db_ff.match_path(path)
                names = [h.rule.name for h in hits]
                self.assertIn(expected, names)

    def test_freefire_profile_vs_generic(self) -> None:
        ff_paths = [
            (r"C:\Users\P\Downloads\Regedit_FF_Capa_VIP.reg", "Regedit Free Fire (Arquivo / Pack)"),
            (r"C:\Users\P\Downloads\Bypass_Emulador_FreeFire_v4.exe", "Bypass de Emulador (Free Fire / Battle Royale)"),
            (r"C:\Users\P\Downloads\Painel_Xit_FF_Aimbot.exe", "Painel / Xit / Mod Menu (Free Fire / BR)"),
            (r"C:\Users\P\Downloads\BSTweaker6.exe", "BSTweaker (BlueStacks Tweaker / Root / Spoof)"),
            (r"C:\Users\P\Downloads\main.2019117431.com.dts.freefireth.obb", "Artefato Free Fire / Battle Royale (APK / OBB / Libs)"),
        ]
        for p, expected in ff_paths:
            with self.subTest(path=p):
                names_ff = [h.rule.name for h in self.db_ff.match_path(p)]
                self.assertIn(expected, names_ff)
                names_gen = [h.rule.name for h in self.db_gen.match_path(p)]
                self.assertNotIn(expected, names_gen)

    def test_extra_signatures_json(self) -> None:
        custom = {
            "hashes": {
                "a" * 64: {"target": "Painel Privado Z", "domain": "cheat_injetor", "note": "v9"}
            },
            "rules": [
                {
                    "name": "Loader Secreto Z",
                    "domain": "cheat_injetor",
                    "exact_exes": ["secretoz.exe"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "custom.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(custom, f)
            db = load_signatures(profile="freefire", extra_path=p)
            self.assertEqual(db.lookup_hash("A" * 64)["target"], "Painel Privado Z")
            hits = db.match_exe_name("secretoz.exe")
            self.assertEqual([h.rule.name for h in hits], ["Loader Secreto Z"])


if __name__ == "__main__":
    unittest.main()
