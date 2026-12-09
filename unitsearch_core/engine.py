"""Orquestrador central de execução dos 17 coletores com isolamento de falhas e cobertura."""

from __future__ import annotations

import os
import platform
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from . import __schema_version__, __version__
from .collectors import BaseCollector, ScanContext
from .collectors.adb_inspector import AdbInspectorCollector
from .collectors.amcache_vss import AmcacheVssCollector
from .collectors.antiforensics import AntiForensicsCollector
from .collectors.browsers import BrowsersCollector
from .collectors.emulator_internals import EmulatorInternalsCollector
from .collectors.eventlogs import EventLogsCollector
from .collectors.filesystem import FilesystemCollector
from .collectors.memory_rust import RustMemoryCollector
from .collectors.network_adb import NetworkAdbCollector
from .collectors.pca_wer_logs import PcaWerLogsCollector
from .collectors.prefetch import PrefetchCollector
from .collectors.processes import ProcessesCollector
from .collectors.recycle_lnk import RecycleLnkCollector
from .collectors.registry_apps import RegistryAppsCollector
from .collectors.registry_execution import RegistryExecutionCollector
from .collectors.registry_shell import RegistryShellCollector
from .collectors.services_drivers import ServicesDriversCollector
from .collectors.usn_journal import UsnJournalCollector
from .models import (
    CollectorStatus,
    Finding,
    STATE_ERROR,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
    ScanConfig,
    ScanReport,
)
from .reporters.json_reporter import compute_payload_sha256
from .scoring import score_and_summarize
from .signatures import load_signatures
from .utils import format_duration_human
from .win32_api import get_uptime_seconds


def build_default_collectors() -> list[BaseCollector]:
    """Ordem lógica: estado vivo -> registro -> logs/binários -> disco -> internals -> profundos -> anti-forense."""
    return [
        ProcessesCollector(),
        RustMemoryCollector(),
        ServicesDriversCollector(),
        NetworkAdbCollector(),
        AdbInspectorCollector(),
        RegistryAppsCollector(),
        RegistryExecutionCollector(),
        RegistryShellCollector(),
        PrefetchCollector(),
        PcaWerLogsCollector(),
        EventLogsCollector(),
        RecycleLnkCollector(),
        FilesystemCollector(),
        EmulatorInternalsCollector(),
        UsnJournalCollector(),
        BrowsersCollector(),
        AmcacheVssCollector(),
        AntiForensicsCollector(),  # roda por último para consolidar sinais de Prefetch/EventLogs/Lixeira/USN!
    ]


def collect_host_info(ctx: ScanContext) -> dict[str, object]:
    uptime_s = get_uptime_seconds()
    return {
        "computer_name": os.environ.get("COMPUTERNAME") or platform.node(),
        "username": os.environ.get("USERNAME") or "",
        "os": platform.platform(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "uptime_seconds": round(uptime_s, 1),
        "uptime_human": format_duration_human(uptime_s),
        "drives": ctx.drives,
    }


ProgressCallback = Callable[[int, int, BaseCollector, Optional[CollectorStatus]], None]


def run_scan(
    config: ScanConfig,
    progress_cb: Optional[ProgressCallback] = None,
    collectors: Optional[list[BaseCollector]] = None,
) -> ScanReport:
    """Executa a auditoria forense completa e retorna o ScanReport assinado com SHA-256."""
    t_start = time.perf_counter()
    sig_db = load_signatures(profile=config.profile, extra_path=config.extra_signatures_path)
    ctx = ScanContext(config=config, signatures=sig_db)
    col_list = collectors if collectors is not None else build_default_collectors()

    raw_findings: list[Finding] = []
    statuses: list[CollectorStatus] = []
    total_cols = len(col_list)

    for idx, col in enumerate(col_list, 1):
        should, reason = col.should_run(ctx)
        if not should:
            st = col.make_status(state=STATE_SKIPPED, message=reason)
            statuses.append(st)
            if progress_cb:
                progress_cb(idx, total_cols, col, st)
            continue

        if progress_cb:
            progress_cb(idx, total_cols, col, None)

        c_start = time.perf_counter()
        try:
            col_findings, st = col.run(ctx)
            st.duration_ms = int((time.perf_counter() - c_start) * 1000)
            st.findings_count = len(col_findings)
            raw_findings.extend(col_findings)
            ctx.all_findings_so_far.extend(col_findings)
        except Exception as exc:
            st = col.make_status(
                state=STATE_ERROR,
                message=f"Erro interno isolado: {type(exc).__name__}: {exc}",
            )
            st.duration_ms = int((time.perf_counter() - c_start) * 1000)

        statuses.append(st)
        if progress_cb:
            progress_cb(idx, total_cols, col, st)

    now_utc = datetime.now(timezone.utc)
    now_local = datetime.now().astimezone()

    targets, af_alerts, timeline, overall_verdict, overall_reason, unique_count = score_and_summarize(
        raw_findings,
        now_utc=now_utc,
        highlight_days=config.highlight_days,
        max_timeline=config.max_timeline,
    )

    ok_n = sum(1 for s in statuses if s.state == STATE_OK)
    partial_n = sum(1 for s in statuses if s.state == STATE_PARTIAL_NO_ADMIN)
    skip_n = sum(1 for s in statuses if s.state == STATE_SKIPPED)
    err_n = sum(1 for s in statuses if s.state == STATE_ERROR)
    active_n = total_cols - skip_n
    restricted_all: list[str] = []
    for s in statuses:
        restricted_all.extend(s.restricted_items)

    coverage_pct = round(((ok_n + 0.5 * partial_n) / max(1, active_n)) * 100.0, 1)
    coverage_summary = {
        "total_collectors": total_cols,
        "active_collectors": active_n,
        "ok": ok_n,
        "partial_no_admin": partial_n,
        "skipped": skip_n,
        "errors": err_n,
        "coverage_percent": coverage_pct,
        "restricted_artifacts": restricted_all,
    }

    report = ScanReport(
        schema_version=__schema_version__,
        app_version=__version__,
        generated_at_utc=now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        generated_at_local=now_local.strftime("%Y-%m-%d %H:%M:%S %z"),
        duration_seconds=round(time.perf_counter() - t_start, 2),
        host_info=collect_host_info(ctx),
        is_admin=ctx.is_admin,
        profile=config.profile,
        mode=config.mode_label,
        recent_days=config.recent_days,
        highlight_days=config.highlight_days,
        overall_verdict=overall_verdict,
        overall_reason=overall_reason,
        coverage_summary=coverage_summary,
        collector_statuses=statuses,
        antiforensics_alerts=af_alerts,
        targets=targets,
        timeline=timeline,
        internals_summary=ctx.internals_summary,
        mouse_regedit_diff=ctx.mouse_regedit_diff,
        memory_summary=ctx.memory_summary,
        total_unique_findings=unique_count,
        total_raw_findings=len(raw_findings),
    )
    report.payload_sha256 = compute_payload_sha256(report.to_payload_dict())
    return report
