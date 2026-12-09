"""Coletor [15]: NTFS USN Journal via DeviceIoControl (criação, renomeação e exclusão recentes)."""

from __future__ import annotations

import os
import winreg
from datetime import datetime, timezone

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
)
from ..utils import filetime_to_dt, filetime_to_iso
from ..win32_api import iter_usn_records, query_usn_journal
from . import BaseCollector, ScanContext

USN_REASON_FILE_CREATE = 0x00000100
USN_REASON_FILE_DELETE = 0x00000200
USN_REASON_RENAME_OLD_NAME = 0x00001000
USN_REASON_RENAME_NEW_NAME = 0x00002000

RELEVANT_MASK = (
    USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
)

INTERESTING_EXTS = frozenset({
    ".exe", ".dll", ".sys", ".pf", ".vdi", ".vmdk", ".vhd", ".vhdx",
    ".apk", ".xapk", ".obb", ".ahk", ".au3", ".reg", ".ct", ".record",
    ".zip", ".rar", ".7z", ".msi",
})


class UsnJournalCollector(BaseCollector):
    name = "usn_journal"
    label = "NTFS USN Journal (criações, renomeações e exclusões recentes)"
    requires_admin = True
    deep_only = True

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        if not (ctx.config.forense_total or ctx.config.enable_usn):
            return False, "Use --forense-total ou --usn para ativar"
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        if not ctx.is_admin:
            return findings, self.make_status(
                state=STATE_PARTIAL_NO_ADMIN,
                message="Leitura do NTFS USN Journal exige privilégios de Administrador",
                restricted_items=["NTFS USN Journal (todos os volumes NTFS)"],
            )

        # Data de instalação do Windows (para detectar USN apagado recentemente)
        install_unix = 0
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                install_unix = int(winreg.QueryValueEx(k, "InstallDate")[0])
        except (OSError, ValueError):
            pass

        cutoff_dt = datetime.fromtimestamp(
            ctx.now_utc.timestamp() - max(1, ctx.config.recent_days) * 86400, tz=timezone.utc
        )

        ntfs_drives = [d for d in ctx.drives if d["filesystem"] == "NTFS"]
        total_records = 0
        pf_deletes = 0
        pf_delete_latest: str | None = None
        journal_info_map: dict[str, dict] = {}

        for drv in ntfs_drives:
            letter = drv["letter"]
            meta = query_usn_journal(letter)
            if meta is None:
                if letter.upper() == "C:":
                    findings.append(
                        Finding(
                            target="USN Journal Ausente / Desabilitado",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector=self.name,
                            category="usn_ausente",
                            detail=f"Volume {letter} não possui NTFS USN Journal ativo (pode ter sido apagado com fsutil usn deletejournal!)",
                            weight=14,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"usn_missing:{letter}",
                        )
                    )
                continue

            journal_info_map[letter] = meta
            first_seen_dt = None
            rename_old_by_frn: dict[int, tuple[str, str | None]] = {}

            for rec in iter_usn_records(
                letter,
                journal_id=meta["journal_id"],
                start_usn=meta["first_usn"],
                reason_mask=RELEVANT_MASK,
                max_records=ctx.config.usn_max_records,
            ):
                total_records += 1
                dt = filetime_to_dt(rec["filetime"])
                if first_seen_dt is None and dt is not None:
                    first_seen_dt = dt
                if dt is not None and dt < cutoff_dt:
                    continue

                fname = rec["filename"]
                if not fname or ctx.is_self(path=fname):
                    continue
                low = fname.lower()
                _stem, ext = os.path.splitext(low)
                if ext not in INTERESTING_EXTS:
                    continue

                reason = rec["reason"]
                ts_iso = filetime_to_iso(rec["filetime"])

                # Rastreia exclusão de arquivos .pf (tentativa de limpar Prefetch!)
                if ext == ".pf" and (reason & USN_REASON_FILE_DELETE):
                    pf_deletes += 1
                    pf_delete_latest = ts_iso or pf_delete_latest

                # Correlaciona renomeações (RENAME_OLD_NAME -> RENAME_NEW_NAME) pelo mesmo FRN
                if reason & USN_REASON_RENAME_OLD_NAME:
                    rename_old_by_frn[rec["frn"]] = (fname, ts_iso)
                if reason & USN_REASON_RENAME_NEW_NAME and rec["frn"] in rename_old_by_frn:
                    old_name, _old_ts = rename_old_by_frn.pop(rec["frn"])
                    old_hits = ctx.signatures.match_basename(old_name)
                    for oh in old_hits:
                        if oh.is_generic or oh.rule.domain == "contextual":
                            continue
                        findings.append(
                            Finding(
                                target=oh.rule.name,
                                domain=oh.rule.domain,
                                collector=self.name,
                                category="usn_renomeacao",
                                detail=f"USN ({letter}) RENOMEADO: '{old_name}' -> '{fname}'",
                                weight=15,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"usn_ren:{oh.rule.name}:{old_name.lower()}:{low}",
                                timestamp_utc=ts_iso,
                            )
                        )
                        if old_name.lower() != low and ext in (".exe", ".dll"):
                            findings.append(
                                Finding(
                                    target="Executável Renomeado (Anti-Detecção)",
                                    domain=DOMAIN_ANTIFORENSICS,
                                    collector=self.name,
                                    category="usn_ocultacao_nome",
                                    detail=f"USN ({letter}) registrou renomeação suspeita: '{old_name}' -> '{fname}'",
                                    weight=14,
                                    confidence=CONF_DEFINITIVE,
                                    dedup_key=f"usn_af_ren:{old_name.lower()}:{low}",
                                    timestamp_utc=ts_iso,
                                )
                            )

                # Verifica assinaturas em criações / exclusões
                if not (reason & (USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE)):
                    continue
                hits = ctx.signatures.match_basename(fname)
                if not hits:
                    continue
                action = "APAGADO" if (reason & USN_REASON_FILE_DELETE) else "CRIADO"
                for h in hits:
                    if h.is_generic:
                        continue
                    w = 10 if (action == "APAGADO" and h.rule.domain != "contextual") else (7 if h.rule.domain != "contextual" else 1)
                    c = CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category=f"usn_{action.lower()}",
                            detail=f"USN ({letter}) {action}: {fname}",
                            weight=w,
                            confidence=c,
                            dedup_key=f"usn:{action}:{h.rule.name}:{low}",
                            timestamp_utc=ts_iso,
                        )
                    )

            # Verifica se o USN Journal do C: parece ter sido recriado há poucos minutos (anti-forense!)
            if letter.upper() == "C:" and first_seen_dt is not None:
                age_min = (ctx.now_utc - first_seen_dt).total_seconds() / 60.0
                win_age_hours = (ctx.now_utc.timestamp() - install_unix) / 3600.0 if install_unix else 9999
                if age_min < 20 and win_age_hours > 24 and total_records < 20_000:
                    findings.append(
                        Finding(
                            target="USN Journal Recém-Apagado / Recriado",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector=self.name,
                            category="usn_recem_recriado",
                            detail=f"Primeiro registro do USN Journal em C: tem apenas {age_min:.1f} min ({total_records} registros) em um Windows antigo — forte indício de 'fsutil usn deletejournal'!",
                            weight=15,
                            confidence=CONF_DEFINITIVE,
                            dedup_key="usn:recently_wiped",
                            timestamp_utc=first_seen_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        )
                    )

        if pf_deletes >= 20:
            findings.append(
                Finding(
                    target="Prefetch Desabilitado / Limpo",
                    domain=DOMAIN_ANTIFORENSICS,
                    collector=self.name,
                    category="usn_prefetch_exclusao_massa",
                    detail=f"USN Journal registrou exclusão de {pf_deletes} arquivos .pf (limpeza manual de Prefetch!)",
                    weight=14,
                    confidence=CONF_DEFINITIVE,
                    dedup_key="usn:pf_mass_delete",
                    timestamp_utc=pf_delete_latest,
                )
            )

        ctx.usn_stats = {"drives": list(journal_info_map.keys()), "records_scanned": total_records, "pf_deletes": pf_deletes}
        return findings, self.make_status(
            state=STATE_OK,
            items_checked=total_records,
            findings_count=len(findings),
            message=f"{total_records} registros USN em {', '.join(journal_info_map.keys()) or 'nenhum volume'} analisados",
        )
