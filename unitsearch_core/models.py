"""Modelos de dados centrais do UnitSearch v2.0."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

# Domínios canônicos
DOMAIN_EMULATOR = "emulador"
DOMAIN_MIRROR_VM = "espelhamento_vm"
DOMAIN_BYPASS_FF = "bypass_freefire"
DOMAIN_CHEAT = "cheat_injetor"
DOMAIN_MACRO = "macro_input"
DOMAIN_ANTIFORENSICS = "anti_forense"
DOMAIN_CONTEXTUAL = "contextual"

DOMAIN_ORDER = (
    DOMAIN_EMULATOR,
    DOMAIN_BYPASS_FF,
    DOMAIN_CHEAT,
    DOMAIN_MACRO,
    DOMAIN_MIRROR_VM,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CONTEXTUAL,
)

DOMAIN_LABELS = {
    DOMAIN_EMULATOR: "Emuladores Android",
    DOMAIN_BYPASS_FF: "Bypass / Free Fire",
    DOMAIN_CHEAT: "Cheats / Injetores / Memória",
    DOMAIN_MACRO: "Macros / Drivers de Input",
    DOMAIN_MIRROR_VM: "Espelhamento / Keymappers / VMs",
    DOMAIN_ANTIFORENSICS: "Anti-Forense / Integridade",
    DOMAIN_CONTEXTUAL: "Contextual / Ferramentas Legítimas",
}

# Níveis de confiança
CONF_DEFINITIVE = "definitiva"
CONF_HIGH = "alta"
CONF_MEDIUM = "media"
CONF_LOW = "baixa"
CONF_INFO = "info"

CONFIDENCE_RANK = {
    CONF_INFO: 0,
    CONF_LOW: 1,
    CONF_MEDIUM: 2,
    CONF_HIGH: 3,
    CONF_DEFINITIVE: 4,
}

# Estados de coletor
STATE_OK = "ok"
STATE_PARTIAL_NO_ADMIN = "parcial_sem_admin"
STATE_SKIPPED = "pulado"
STATE_ERROR = "erro"

# Vereditos por alvo
VERDICT_RUNNING = "EM EXECUÇÃO AGORA"
VERDICT_CONFIRMED_RECENT = "USO CONFIRMADO (RECENTE)"
VERDICT_CONFIRMED = "INSTALADO / HISTÓRICO CONFIRMADO"
VERDICT_PROBABLE = "VESTÍGIOS PROVÁVEIS"
VERDICT_WEAK = "INDÍCIO FRACO / CONTEXTUAL"

# Vereditos gerais
OVERALL_DETECTED = "DETECTADO — ALTA CONFIANÇA"
OVERALL_ANTIFORENSICS = "ALERTA ANTI-FORENSE"
OVERALL_SUSPICIOUS = "SUSPEITO — REVISÃO MANUAL"
OVERALL_ATTENTION = "ATENÇÃO / CONTEXTUAL"
OVERALL_CLEAN = "LIMPO"

# Recência
RECENCY_ACTIVE = "ativo_agora"
RECENCY_24H = "hoje_24h"
RECENCY_7D = "7_dias"
RECENCY_30D = "30_dias"
RECENCY_OLD = "antigo"
RECENCY_UNKNOWN = "desconhecido"


@dataclass
class Finding:
    """Um achado forense normalizado produzido por um coletor."""

    target: str
    domain: str
    collector: str
    category: str
    detail: str
    weight: int
    confidence: str = CONF_MEDIUM
    dedup_key: str = ""
    timestamp_utc: Optional[str] = None
    path: Optional[str] = None
    sha256: Optional[str] = None
    pe_info: Optional[dict[str, str]] = None
    signer: Optional[dict[str, Any]] = None
    extra: dict[str, Any] = field(default_factory=dict)
    occurrences: int = 1
    is_generic: bool = False
    active_now: bool = False
    recency_bucket: str = RECENCY_UNKNOWN

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CollectorStatus:
    """Resultado operacional e de cobertura de um coletor."""

    name: str
    label: str
    state: str
    duration_ms: int = 0
    items_checked: int = 0
    findings_count: int = 0
    requires_admin: bool = False
    message: str = ""
    restricted_items: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TargetSummary:
    """Resumo consolidado, deduplicado e com veredito de um alvo detectado."""

    target: str
    domain: str
    verdict: str
    score: int
    raw_score: int
    independent_sources: list[str]
    max_confidence: str
    active_now: bool
    latest_timestamp_utc: Optional[str]
    recency_bucket: str
    findings_count: int
    total_occurrences: int
    collector_scores: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


@dataclass
class TimelineEvent:
    """Entrada unificada na linha do tempo forense."""

    timestamp_utc: str
    recency_bucket: str
    target: str
    domain: str
    collector: str
    category: str
    confidence: str
    detail: str
    path: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanConfig:
    """Configuração de execução da auditoria."""

    profile: str = "freefire"
    forense_total: bool = False
    deep_disk: bool = False
    max_depth: int = 8
    enable_usn: bool = False
    enable_browsers: bool = False
    enable_amcache: bool = False
    amcache_file: Optional[str] = None
    create_vss: bool = False
    enable_adb: bool = True
    enable_memory_rust: bool = True
    deep_memory: bool = False
    recent_days: int = 30
    highlight_days: int = 7
    extra_signatures_path: Optional[str] = None
    json_path: Optional[str] = None
    html_path: Optional[str] = None
    no_color: bool = False
    quiet: bool = False
    max_timeline: int = 200
    max_hash_mb: int = 128
    max_pe_inspect_files: int = 400
    eventlog_max_per_channel: int = 1500
    usn_max_records: int = 250_000
    exclude_paths: list[str] = field(default_factory=list)

    @property
    def mode_label(self) -> str:
        if self.forense_total:
            return "forense-total"
        extras = []
        if self.deep_disk:
            extras.append("profundo")
        if self.enable_usn:
            extras.append("usn")
        if self.enable_browsers:
            extras.append("navegadores")
        if self.enable_amcache or self.amcache_file:
            extras.append("amcache")
        if self.deep_memory:
            extras.append("mem-profunda")
        return "padrao+" + "+".join(extras) if extras else "padrao"


@dataclass
class ScanReport:
    """Relatório completo e versionado da varredura."""

    schema_version: str
    app_version: str
    generated_at_utc: str
    generated_at_local: str
    duration_seconds: float
    host_info: dict[str, Any]
    is_admin: bool
    profile: str
    mode: str
    recent_days: int
    highlight_days: int
    overall_verdict: str
    overall_reason: str
    coverage_summary: dict[str, Any]
    collector_statuses: list[CollectorStatus]
    antiforensics_alerts: list[Finding]
    targets: list[TargetSummary]
    timeline: list[TimelineEvent]
    internals_summary: dict[str, Any] = field(default_factory=dict)
    mouse_regedit_diff: dict[str, Any] = field(default_factory=dict)
    memory_summary: dict[str, Any] = field(default_factory=dict)
    total_unique_findings: int = 0
    total_raw_findings: int = 0
    payload_sha256: str = ""

    def to_payload_dict(self) -> dict[str, Any]:
        """Retorna o dicionário canônico sem o campo payload_sha256 (para cálculo de hash)."""
        return {
            "schema_version": self.schema_version,
            "app_version": self.app_version,
            "generated_at_utc": self.generated_at_utc,
            "generated_at_local": self.generated_at_local,
            "duration_seconds": self.duration_seconds,
            "host_info": self.host_info,
            "is_admin": self.is_admin,
            "profile": self.profile,
            "mode": self.mode,
            "recent_days": self.recent_days,
            "highlight_days": self.highlight_days,
            "overall_verdict": self.overall_verdict,
            "overall_reason": self.overall_reason,
            "coverage_summary": self.coverage_summary,
            "collector_statuses": [c.to_dict() for c in self.collector_statuses],
            "antiforensics_alerts": [f.to_dict() for f in self.antiforensics_alerts],
            "targets": [t.to_dict() for t in self.targets],
            "timeline": [e.to_dict() for e in self.timeline],
            "internals_summary": self.internals_summary,
            "mouse_regedit_diff": self.mouse_regedit_diff,
            "memory_summary": self.memory_summary,
            "total_unique_findings": self.total_unique_findings,
            "total_raw_findings": self.total_raw_findings,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.to_payload_dict()
        d["payload_sha256"] = self.payload_sha256
        return d
