"""Testes dos relatórios JSON v2.0 (integridade SHA-256) e HTML offline (proteção XSS)."""

from __future__ import annotations

import os
import tempfile
import unittest

from unitsearch_core import __schema_version__, __version__
from unitsearch_core.models import (
    CONF_DEFINITIVE,
    CollectorStatus,
    DOMAIN_EMULATOR,
    Finding,
    OVERALL_DETECTED,
    STATE_OK,
    ScanReport,
    TargetSummary,
    TimelineEvent,
    VERDICT_CONFIRMED_RECENT,
)
from unitsearch_core.reporters.html_reporter import render_html_report
from unitsearch_core.reporters.json_reporter import (
    compute_payload_sha256,
    verify_json_report,
    write_json_report,
)


def _sample_report(xss_payload: str = "") -> ScanReport:
    detail = f"Encontrado em C:\\Temp\\{xss_payload}hd-player.exe"
    f = Finding(
        target="BlueStacks",
        domain=DOMAIN_EMULATOR,
        collector="processes",
        category="processo_exact_exe",
        detail=detail,
        weight=12,
        confidence=CONF_DEFINITIVE,
        dedup_key="proc:bs",
        timestamp_utc="2026-12-08T23:00:00Z",
    )
    ts = TargetSummary(
        target="BlueStacks",
        domain=DOMAIN_EMULATOR,
        verdict=VERDICT_CONFIRMED_RECENT,
        score=12,
        raw_score=12,
        independent_sources=["processes"],
        max_confidence=CONF_DEFINITIVE,
        active_now=False,
        latest_timestamp_utc="2026-12-08T23:00:00Z",
        recency_bucket="hoje_24h",
        findings_count=1,
        total_occurrences=1,
        findings=[f],
    )
    rep = ScanReport(
        schema_version=__schema_version__,
        app_version=__version__,
        generated_at_utc="2026-12-09T00:00:00Z",
        generated_at_local="2026-12-08 21:00:00 -0300",
        duration_seconds=1.23,
        host_info={"computer_name": "TEST-PC", "username": "tester", "os": "Windows-11", "uptime_human": "2h"},
        is_admin=True,
        profile="freefire",
        mode="padrao",
        recent_days=30,
        highlight_days=7,
        overall_verdict=OVERALL_DETECTED,
        overall_reason="1 alvo confirmado: BlueStacks.",
        coverage_summary={"total_collectors": 1, "active_collectors": 1, "ok": 1, "partial_no_admin": 0, "skipped": 0, "errors": 0, "coverage_percent": 100.0, "restricted_artifacts": []},
        collector_statuses=[CollectorStatus(name="processes", label="Processos", state=STATE_OK, duration_ms=50, items_checked=10, findings_count=1, message="ok")],
        antiforensics_alerts=[],
        targets=[ts],
        timeline=[TimelineEvent("2026-12-08T23:00:00Z", "hoje_24h", "BlueStacks", DOMAIN_EMULATOR, "processes", "processo_exact_exe", CONF_DEFINITIVE, detail)],
        total_unique_findings=1,
        total_raw_findings=1,
    )
    rep.payload_sha256 = compute_payload_sha256(rep.to_payload_dict())
    return rep


class TestReporters(unittest.TestCase):
    def test_json_integrity_and_tamper_detection(self) -> None:
        rep = _sample_report()
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "rep.json")
            digest = write_json_report(rep, p)
            self.assertEqual(len(digest), 64)

            ok, _msg, stored, computed = verify_json_report(p)
            self.assertTrue(ok)
            self.assertEqual(stored, computed)

            # Adultera 1 caractere do JSON e garante que --verificar-json detecta
            with open(p, "r", encoding="utf-8") as f:
                txt = f.read()
            with open(p, "w", encoding="utf-8") as f:
                f.write(txt.replace("BlueStacks", "BlueStackZ", 1))
            ok2, msg2, _s2, _c2 = verify_json_report(p)
            self.assertFalse(ok2)
            self.assertIn("ADULTERADO", msg2)

    def test_html_offline_escapes_xss_payload(self) -> None:
        xss = "</script><script>alert('xss')</script><img onerror=alert(1) src=x>"
        rep = _sample_report(xss_payload=xss)
        html_out = render_html_report(rep)
        # Nunca deve conter a tag </script> injetada literalmente no JSON embutido
        self.assertNotIn("<script>alert('xss')</script>", html_out)
        self.assertIn("\\u003c/script\\u003e", html_out)
        self.assertIn("unitsearch-data", html_out)


if __name__ == "__main__":
    unittest.main()
