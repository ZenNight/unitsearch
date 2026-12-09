"""Testes de configs internas de emuladores e auditoria Regedit Mouse Free Fire."""

from __future__ import annotations

import unittest

from unitsearch_core.collectors.emulator_internals import (
    parse_bluestacks_conf,
    parse_ldplayer_config,
    parse_smartgaga_ini,
)
from unitsearch_core.collectors.registry_apps import analyze_mouse_regedit_dict
from unitsearch_core.signatures.freefire import (
    DEFAULT_SMOOTH_MOUSE_X_CURVE,
    DEFAULT_SMOOTH_MOUSE_Y_CURVE,
    DEFAULT_WINDOWS_MOUSE_VALUES,
)


class TestEmulatorInternals(unittest.TestCase):
    def test_parse_bluestacks_conf(self) -> None:
        sample = """
bst.enable_adb_access="1"
bst.feature.rooting="1"
bst.instance.Pie64.adb_port="5555"
bst.instance.Pie64.enable_root_access="1"
bst.instance.Pie64.device_profile_code="ASUS_I001DA"
bst.instance.Pie64.last_app="com.dts.freefireth"
"""
        parsed = parse_bluestacks_conf(sample)
        self.assertEqual(parsed["instances"], ["pie64"])
        self.assertTrue(parsed["root_enabled"])
        self.assertTrue(parsed["adb_enabled"])
        self.assertEqual(parsed["adb_ports"], [5555])
        self.assertIn("ASUS_I001DA", parsed["spoofed_models"])
        self.assertTrue(any("com.dts.freefireth" in g for g in parsed["detected_games"]))

    def test_parse_ldplayer_config(self) -> None:
        sample = '{"propertySettings.phoneModel":"ASUS_I001DA","propertySettings.phoneManufacturer":"ASUS","basicSettings.rootMode":true,"basicSettings.adbDebug":1}'
        parsed = parse_ldplayer_config(sample)
        self.assertTrue(parsed["root_enabled"])
        self.assertTrue(parsed["adb_debug"])
        self.assertTrue(parsed["spoofed_model"])

    def test_parse_smartgaga_ini(self) -> None:
        sample = """
[Config]
RenderMode=DirectX
Root=1
LastPackage=com.dts.freefiremax
"""
        parsed = parse_smartgaga_ini(sample)
        self.assertEqual(parsed["render_mode"], "DirectX")
        self.assertTrue(parsed["root"])
        self.assertTrue(any("com.dts.freefiremax" in g for g in parsed["games"]))


class TestMouseRegeditAudit(unittest.TestCase):
    def test_clean_windows_mouse_not_suspicious(self) -> None:
        vals = dict(DEFAULT_WINDOWS_MOUSE_VALUES)
        vals["SmoothMouseXCurve"] = DEFAULT_SMOOTH_MOUSE_X_CURVE
        vals["SmoothMouseYCurve"] = DEFAULT_SMOOTH_MOUSE_Y_CURVE
        # Desativar aceleração do Windows (MouseSpeed=0) é legítimo em FPS!
        vals["MouseSpeed"] = "0"
        vals["MouseThreshold1"] = "0"
        vals["MouseThreshold2"] = "0"
        diff = analyze_mouse_regedit_dict(vals)
        self.assertFalse(diff["is_suspicious"])
        self.assertEqual(diff["suspicious_ff_keys"], [])

    def test_injected_ff_regedit_detected(self) -> None:
        vals = dict(DEFAULT_WINDOWS_MOUSE_VALUES)
        vals["MouseSensitivity"] = "25"  # fora da faixa 1..20 da UI do Windows
        vals["SmoothMouseYCurve"] = b"\x00" * 40
        vals["HeadShot"] = "999"
        vals["AimLock"] = "1"
        diff = analyze_mouse_regedit_dict(vals, touch_values={"Latency": 1, "AimFov": 90})
        self.assertTrue(diff["is_suspicious"])
        self.assertTrue(diff["has_out_of_range_sensitivity"])
        self.assertTrue(diff["curve_modified"]["SmoothMouseYCurve"])
        names = {x["name"] for x in diff["suspicious_ff_keys"]}
        self.assertIn("HeadShot", names)
        self.assertIn("AimLock", names)
        self.assertIn("TouchPrediction\\AimFov", names)


if __name__ == "__main__":
    unittest.main()
