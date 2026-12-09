"""Motor de pontuação, deduplicação pré-score, caps por coletor, corroboração e timeline."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from .models import (
    CONFIDENCE_RANK,
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CONTEXTUAL,
    DOMAIN_ORDER,
    Finding,
    OVERALL_ANTIFORENSICS,
    OVERALL_ATTENTION,
    OVERALL_CLEAN,
    OVERALL_DETECTED,
    OVERALL_SUSPICIOUS,
    RECENCY_24H,
    RECENCY_ACTIVE,
    RECENCY_UNKNOWN,
    TargetSummary,
    TimelineEvent,
    VERDICT_CONFIRMED,
    VERDICT_CONFIRMED_RECENT,
    VERDICT_PROBABLE,
    VERDICT_RUNNING,
    VERDICT_WEAK,
)
from .utils import classify_recency, parse_iso_utc

# Teto de contribuição por coletor para um mesmo alvo (impede que 500 arquivos inflem o score)
COLLECTOR_SCORE_CAPS: dict[str, int] = {
    "pe_rename": 25,
    "memory_rust": 22,
    "processes": 20,
    "services_drivers": 18,
    "adb_inspector": 18,
    "emulator_internals": 18,
    "registry_execution": 16,
    "prefetch": 14,
    "amcache_vss": 14,
    "usn_journal": 14,
    "eventlogs": 14,
    "registry_apps": 14,
    "pca_wer_logs": 12,
    "recycle_lnk": 12,
    "browsers": 10,
    "network_adb": 10,
    "filesystem": 8,
    "registry_shell": 7,
    "antiforensics": 20,
}

DEFAULT_COLLECTOR_CAP = 10


def _pick_newer_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if not a:
        return b
    if not b:
        return a
    da = parse_iso_utc(a)
    db = parse_iso_utc(b)
    if da and db:
        return a if da >= db else b
    return max(a, b)


def deduplicate_findings(raw_findings: list[Finding], now_utc: Optional[datetime] = None) -> list[Finding]:
    """Mescla achados duplicados ANTES do cálculo de pontuação."""
    ref = now_utc or datetime.now(timezone.utc)
    merged: dict[tuple[str, str, str], Finding] = {}

    for f in raw_findings:
        key_part = (f.dedup_key or f"{f.category}:{f.detail[:140]}").strip().lower()
        key = (f.target, f.collector, key_part)
        existing = merged.get(key)
        if existing is None:
            f.recency_bucket = classify_recency(f.timestamp_utc, ref, active_now=f.active_now)
            merged[key] = f
        else:
            existing.occurrences += max(1, f.occurrences)
            existing.weight = max(existing.weight, f.weight)
            if CONFIDENCE_RANK.get(f.confidence, 0) > CONFIDENCE_RANK.get(existing.confidence, 0):
                existing.confidence = f.confidence
            existing.timestamp_utc = _pick_newer_iso(existing.timestamp_utc, f.timestamp_utc)
            existing.active_now = existing.active_now or f.active_now
            existing.is_generic = existing.is_generic and f.is_generic
            if not existing.sha256 and f.sha256:
                existing.sha256 = f.sha256
            if not existing.pe_info and f.pe_info:
                existing.pe_info = f.pe_info
            if not existing.signer and f.signer:
                existing.signer = f.signer
            existing.recency_bucket = classify_recency(existing.timestamp_utc, ref, active_now=existing.active_now)

    # Desambiguação cruzada MSI App Player vs BlueStacks no mesmo caminho
    msi_paths = {
        (f.path or "").lower()
        for f in merged.values()
        if f.target == "MSI App Player" and f.path
    }
    if msi_paths:
        filtered: list[Finding] = []
        for f in merged.values():
            if f.target == "BlueStacks" and f.path and (
                f.path.lower() in msi_paths or "bluestacks_msi" in f.path.lower() or "msi app player" in f.path.lower()
            ):
                continue
            filtered.append(f)
        return filtered

    return list(merged.values())


def score_and_summarize(
    raw_findings: list[Finding],
    now_utc: Optional[datetime] = None,
    highlight_days: int = 7,
    max_timeline: int = 200,
) -> tuple[list[TargetSummary], list[Finding], list[TimelineEvent], str, str, int]:
    """Deduplica, aplica caps, corrobora multi-fonte, calcula vereditos e monta a timeline."""
    ref = now_utc or datetime.now(timezone.utc)
    unique = deduplicate_findings(raw_findings, now_utc=ref)

    by_target: dict[str, list[Finding]] = {}
    for f in unique:
        by_target.setdefault(f.target, []).append(f)

    summaries: list[TargetSummary] = []
    antiforensics_alerts: list[Finding] = []

    domain_prio = {d: i for i, d in enumerate(DOMAIN_ORDER)}

    for target, items in by_target.items():
        # Escolhe domínio de maior prioridade se o alvo tiver domínios mistos
        domain = min((i.domain for i in items), key=lambda d: domain_prio.get(d, 99))

        # Soma com teto por coletor
        per_collector_raw: dict[str, int] = {}
        for it in items:
            per_collector_raw[it.collector] = per_collector_raw.get(it.collector, 0) + max(0, int(it.weight))

        collector_scores: dict[str, int] = {}
        for col, raw_val in per_collector_raw.items():
            cap = COLLECTOR_SCORE_CAPS.get(col, DEFAULT_COLLECTOR_CAP)
            collector_scores[col] = min(raw_val, cap)

        total_capped = sum(collector_scores.values())
        total_raw = sum(per_collector_raw.values())

        non_generic_items = [i for i in items if not i.is_generic]
        independent_sources = sorted({i.collector for i in non_generic_items})
        high_sources = sorted({
            i.collector for i in non_generic_items
            if CONFIDENCE_RANK.get(i.confidence, 0) >= CONFIDENCE_RANK[CONF_HIGH]
        })
        has_definitive = any(i.confidence == CONF_DEFINITIVE for i in non_generic_items)
        active_now = any(i.active_now and not i.is_generic for i in items) and domain != DOMAIN_CONTEXTUAL

        max_conf = max(
            (i.confidence for i in items),
            key=lambda c: CONFIDENCE_RANK.get(c, 0),
            default=CONF_INFO,
        )

        latest_ts: Optional[str] = None
        for it in items:
            latest_ts = _pick_newer_iso(latest_ts, it.timestamp_utc)

        recency = RECENCY_ACTIVE if active_now else classify_recency(latest_ts, ref)
        is_recent = False
        if latest_ts:
            ldt = parse_iso_utc(latest_ts)
            if ldt and (ref - ldt).total_seconds() <= max(1, highlight_days) * 86400:
                is_recent = True

        # Veredito do alvo (regras rígidas anti-falso-positivo)
        if domain == DOMAIN_CONTEXTUAL or not non_generic_items:
            verdict = VERDICT_WEAK
        elif active_now:
            verdict = VERDICT_RUNNING
        elif has_definitive or (len(high_sources) >= 2 and total_capped >= 12) or (len(independent_sources) >= 3 and total_capped >= 14):
            verdict = VERDICT_CONFIRMED_RECENT if is_recent else VERDICT_CONFIRMED
        elif total_capped >= 6 and CONFIDENCE_RANK.get(max_conf, 0) >= CONFIDENCE_RANK["media"]:
            verdict = VERDICT_PROBABLE
        else:
            verdict = VERDICT_WEAK

        # Ordena achados internos por ativo, confiança, peso e data
        items_sorted = sorted(
            items,
            key=lambda x: (
                0 if x.active_now else 1,
                -CONFIDENCE_RANK.get(x.confidence, 0),
                -x.weight,
                x.timestamp_utc or "",
            ),
        )

        if domain == DOMAIN_ANTIFORENSICS:
            antiforensics_alerts.extend(items_sorted)

        summaries.append(
            TargetSummary(
                target=target,
                domain=domain,
                verdict=verdict,
                score=total_capped,
                raw_score=total_raw,
                independent_sources=independent_sources or sorted({i.collector for i in items}),
                max_confidence=max_conf,
                active_now=active_now,
                latest_timestamp_utc=latest_ts,
                recency_bucket=recency,
                findings_count=len(items_sorted),
                total_occurrences=sum(i.occurrences for i in items_sorted),
                collector_scores=collector_scores,
                findings=items_sorted,
            )
        )

    verdict_rank = {
        VERDICT_RUNNING: 0,
        VERDICT_CONFIRMED_RECENT: 1,
        VERDICT_CONFIRMED: 2,
        VERDICT_PROBABLE: 3,
        VERDICT_WEAK: 4,
    }
    summaries.sort(
        key=lambda s: (
            1 if s.domain == DOMAIN_CONTEXTUAL else 0,
            verdict_rank.get(s.verdict, 9),
            domain_prio.get(s.domain, 99),
            -s.score,
            s.target.lower(),
        )
    )

    # Alertas anti-forense ordenados por confiança/peso
    antiforensics_alerts.sort(
        key=lambda x: (-CONFIDENCE_RANK.get(x.confidence, 0), -x.weight, x.timestamp_utc or ""),
    )

    # Veredito geral da auditoria
    primary_targets = [s for s in summaries if s.domain not in (DOMAIN_CONTEXTUAL, DOMAIN_ANTIFORENSICS)]
    confirmed_primary = [
        s for s in primary_targets
        if s.verdict in (VERDICT_RUNNING, VERDICT_CONFIRMED_RECENT, VERDICT_CONFIRMED)
    ]
    probable_primary = [s for s in primary_targets if s.verdict == VERDICT_PROBABLE]
    strong_af = [
        s for s in summaries
        if s.domain == DOMAIN_ANTIFORENSICS
        and s.verdict in (VERDICT_RUNNING, VERDICT_CONFIRMED_RECENT, VERDICT_CONFIRMED)
    ]
    probable_af = [
        s for s in summaries
        if s.domain == DOMAIN_ANTIFORENSICS and s.verdict == VERDICT_PROBABLE
    ]

    if confirmed_primary:
        overall_verdict = OVERALL_DETECTED
        names = ", ".join(s.target for s in confirmed_primary[:4])
        extra_n = f" (+{len(confirmed_primary) - 4})" if len(confirmed_primary) > 4 else ""
        af_note = f" | Também há {len(antiforensics_alerts)} alerta(s) anti-forense." if strong_af else ""
        overall_reason = f"{len(confirmed_primary)} alvo(s) confirmado(s): {names}{extra_n}.{af_note}"
    elif strong_af:
        overall_verdict = OVERALL_ANTIFORENSICS
        names = ", ".join(s.target for s in strong_af[:3])
        overall_reason = f"Sinais fortes de limpeza/ocultação detectados: {names}."
    elif probable_primary or probable_af:
        overall_verdict = OVERALL_SUSPICIOUS
        all_p = probable_primary + probable_af
        names = ", ".join(s.target for s in all_p[:4])
        overall_reason = f"{len(all_p)} vestígio(s) provável(is) exigindo revisão manual: {names}."
    elif summaries:
        overall_verdict = OVERALL_ATTENTION
        overall_reason = f"Nenhum alvo confirmado; apenas {len(summaries)} item(ns) contextual(is)/fraco(s)."
    else:
        overall_verdict = OVERALL_CLEAN
        overall_reason = "Nenhum vestígio de emulador, bypass, cheat, macro ou anti-forense encontrado."

    # Linha do tempo forense unificada (mais recente primeiro)
    timed = [f for f in unique if f.timestamp_utc and parse_iso_utc(f.timestamp_utc) is not None]
    timed.sort(
        key=lambda f: (
            parse_iso_utc(f.timestamp_utc) or datetime.min.replace(tzinfo=timezone.utc),
            CONFIDENCE_RANK.get(f.confidence, 0),
        ),
        reverse=True,
    )
    timeline = [
        TimelineEvent(
            timestamp_utc=f.timestamp_utc or "",
            recency_bucket=f.recency_bucket or RECENCY_UNKNOWN,
            target=f.target,
            domain=f.domain,
            collector=f.collector,
            category=f.category,
            confidence=f.confidence,
            detail=f.detail,
            path=f.path,
        )
        for f in timed[:max_timeline]
    ]

    return summaries, antiforensics_alerts, timeline, overall_verdict, overall_reason, len(unique)
