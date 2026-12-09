"""Infraestrutura comum e contexto compartilhado entre os 17 coletores forenses."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from ..models import CollectorStatus, Finding, ScanConfig, STATE_OK
from ..signatures.schema import SignatureDatabase
from ..utils import get_self_exclusion_paths, is_self_path
from ..win32_api import build_device_map, is_admin, list_drives


@dataclass
class ScanContext:
    """Estado compartilhado somente leitura e telemetria cruzada entre coletores."""

    config: ScanConfig
    signatures: SignatureDatabase
    is_admin: bool = field(default_factory=is_admin)
    now_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    device_map: dict[str, str] = field(default_factory=build_device_map)
    drives: list[dict[str, str]] = field(default_factory=list)
    self_pid: int = field(default_factory=os.getpid)
    self_paths: tuple[str, ...] = ()
    # Dados compartilhados produzidos por coletores iniciais e consumidos pelos demais
    processes_cache: list[dict[str, Any]] = field(default_factory=list)
    pid_to_name: dict[int, str] = field(default_factory=dict)
    services_state_map: dict[str, str] = field(default_factory=dict)
    listening_ports: set[int] = field(default_factory=set)
    discovered_emulator_dirs: dict[str, set[str]] = field(default_factory=dict)
    # Resumos específicos para relatório HTML/JSON
    internals_summary: dict[str, Any] = field(default_factory=dict)
    mouse_regedit_diff: dict[str, Any] = field(default_factory=dict)
    memory_summary: dict[str, Any] = field(default_factory=dict)
    # Sinais passados para antiforensics.py
    evtx_cleared_events: list[dict[str, Any]] = field(default_factory=list)
    clock_change_events: list[dict[str, Any]] = field(default_factory=list)
    defender_tamper_events: list[dict[str, Any]] = field(default_factory=list)
    prefetch_stats: dict[str, Any] = field(default_factory=dict)
    recycle_recent_count: int = 0
    usn_stats: dict[str, Any] = field(default_factory=dict)
    all_findings_so_far: list[Finding] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.drives:
            self.drives = list_drives(include_removable=True)
        extras = list(self.config.exclude_paths)
        if self.config.json_path:
            extras.append(self.config.json_path)
        if self.config.html_path:
            extras.append(self.config.html_path)
        self.self_paths = get_self_exclusion_paths(extras)

    def is_self(self, path: Optional[str] = None, pid: Optional[int] = None) -> bool:
        if pid is not None and pid == self.self_pid:
            return True
        if path and is_self_path(path, self.self_paths):
            return True
        return False

    def remember_emulator_dir(self, emulator_name: str, folder: str) -> None:
        if not folder or not os.path.isdir(folder):
            return
        norm = os.path.normpath(folder)
        self.discovered_emulator_dirs.setdefault(emulator_name, set()).add(norm)


class BaseCollector:
    """Classe base para todos os coletores forenses."""

    name: str = "base"
    label: str = "Coletor Base"
    requires_admin: bool = False
    deep_only: bool = False

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        raise NotImplementedError

    def make_status(
        self,
        state: str = STATE_OK,
        items_checked: int = 0,
        findings_count: int = 0,
        message: str = "",
        restricted_items: Optional[list[str]] = None,
    ) -> CollectorStatus:
        return CollectorStatus(
            name=self.name,
            label=self.label,
            state=state,
            items_checked=items_checked,
            findings_count=findings_count,
            requires_admin=self.requires_admin,
            message=message,
            restricted_items=restricted_items or [],
        )
