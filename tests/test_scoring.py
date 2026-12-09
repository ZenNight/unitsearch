"""Testes do motor de pontuação: deduplicação pré-score, caps, genéricos e vereditos."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from unitsearch_core.models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CONF_MEDIUM,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CONTEXTUAL,
    DOMAIN_EMULATOR,
    Finding,
    OVERALL_ANTIFORENSICS,
    OVERALL_ATTENTION,
    OVERALL_CLEAN,
    OVERALL_DETECTED,
    VERDICT_CONFIRMED,
    VERDICT_CONFIRMED_RECENT,
    VERDICT_RUNNING,
    VERDICT_WEAK,
)
from unitsearch_core.scoring import COLLECTOR_SCORE_CAPS, score_and_summarize


class TestScoringEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)

    def test_dedup_before_score_and_collector_cap(self) -> None:
        # 50 arquivos na mesma pasta NÃO podem explodir o score acima do cap de 'filesystem'
        raw = [
            Finding(
                target="LDPlayer",
                domain=DOMAIN_EMULATOR,
                collector="filesystem",
                category="arquivo_name",
                detail=f"C:\\LDPlayer\\file_{i}.dat",
                weight=4,
                confidence=CONF_MEDIUM,
                dedup_key=f"file:ld:{i}",
            )
            for i in range(50)
        ]
        # Mais 10 duplicatas idênticas do mesmo dedup_key
        for _ in range(10):
            raw.append(
                Finding(
                    target="LDPlayer",
                    domain=DOMAIN_EMULATOR,
                    collector="filesystem",
                    category="arquivo_name",
                    detail="C:\\LDPlayer\\file_0.dat",
                    weight=4,
                    confidence=CONF_MEDIUM,
                    dedup_key="file:ld:0",
                )
            )
        summaries, _af, _tl, _ov, _reason, unique_n = score_and_summarize(raw, now_utc=self.now)
        self.assertEqual(unique_n, 50)
        self.assertEqual(len(summaries), 1)
        s = summaries[0]
        self.assertEqual(s.score, COLLECTOR_SCORE_CAPS["filesystem"])
        # Apenas 1 coletor com confiança média -> NÃO pode virar CONFIRMADO!
        self.assertNotIn(s.verdict, (VERDICT_CONFIRMED, VERDICT_CONFIRMED_RECENT, VERDICT_RUNNING))

    def test_generic_exe_alone_stays_weak(self) -> None:
        raw = [
            Finding(
                target="Genymotion",
                domain=DOMAIN_EMULATOR,
                collector="processes",
                category="processo_generic_exe",
                detail="player.exe (PID 123)",
                weight=2,
                confidence=CONF_LOW,
                dedup_key="proc:player",
                is_generic=True,
                active_now=False,
            )
        ]
        summaries, _af, _tl, ov, _r, _u = score_and_summarize(raw, now_utc=self.now)
        self.assertEqual(summaries[0].verdict, VERDICT_WEAK)
        self.assertEqual(ov, OVERALL_ATTENTION)

    def test_multi_source_corroboration_and_recency(self) -> None:
        raw = [
            Finding(
                target="BlueStacks",
                domain=DOMAIN_EMULATOR,
                collector="registry_execution",
                category="bam_execucao",
                detail=r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                weight=11,
                confidence=CONF_HIGH,
                dedup_key="bam:bs",
                timestamp_utc="2026-12-08T22:00:00Z",
            ),
            Finding(
                target="BlueStacks",
                domain=DOMAIN_EMULATOR,
                collector="network_adb",
                category="firewall_rule",
                detail="Regra Firewall BlueStacks",
                weight=7,
                confidence=CONF_HIGH,
                dedup_key="fw:bs",
            ),
        ]
        summaries, _af, tl, ov, _r, _u = score_and_summarize(raw, now_utc=self.now, highlight_days=7)
        self.assertEqual(summaries[0].verdict, VERDICT_CONFIRMED_RECENT)
        self.assertEqual(ov, OVERALL_DETECTED)
        self.assertEqual(len(tl), 1)
        self.assertEqual(tl[0].timestamp_utc, "2026-12-08T22:00:00Z")

    def test_antiforensics_only_overall_verdict(self) -> None:
        raw = [
            Finding(
                target="Limpeza de Event Logs",
                domain=DOMAIN_ANTIFORENSICS,
                collector="eventlogs",
                category="evtx_limpo_104",
                detail="System log limpo",
                weight=15,
                confidence=CONF_DEFINITIVE,
                dedup_key="evtx:104",
                timestamp_utc="2026-12-08T23:50:00Z",
            )
        ]
        _s, af, _tl, ov, _r, _u = score_and_summarize(raw, now_utc=self.now)
        self.assertEqual(len(af), 1)
        self.assertEqual(ov, OVERALL_ANTIFORENSICS)

    def test_contextual_never_triggers_detected(self) -> None:
        raw = [
            Finding(
                target="VirtualBox (VM / base de emuladores)",
                domain=DOMAIN_CONTEXTUAL,
                collector="registry_apps",
                category="programa_instalado",
                detail="Oracle VM VirtualBox",
                weight=3,
                confidence=CONF_INFO,
                dedup_key="vb",
            )
        ]
        summaries, _af, _tl, ov, _r, _u = score_and_summarize(raw, now_utc=self.now)
        self.assertEqual(summaries[0].verdict, VERDICT_WEAK)
        self.assertEqual(ov, OVERALL_ATTENTION)

    def test_empty_clean(self) -> None:
        _s, _af, _tl, ov, _r, _u = score_and_summarize([], now_utc=self.now)
        self.assertEqual(ov, OVERALL_CLEAN)


if __name__ == "__main__":
    unittest.main()
