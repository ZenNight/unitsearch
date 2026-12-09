"""Coletor [8]: Windows Prefetch (.pf) com descompressão MAM, 8 timestamps e DLLs referenciadas."""

from __future__ import annotations

import os
import winreg

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CollectorStatus,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..parsers.prefetch_pf import parse_prefetch_file
from ..utils import normalize_device_path, unix_to_iso
from . import BaseCollector, ScanContext


class PrefetchCollector(BaseCollector):
    name = "prefetch"
    label = "Prefetch (MAM Win10/11, 8 timestamps e DLLs referenciadas)"
    requires_admin = True

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        pf_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Prefetch")

        # Verifica EnablePrefetcher no registro (para antiforensics.py)
        enable_pf = None
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
            ) as k:
                enable_pf = int(winreg.QueryValueEx(k, "EnablePrefetcher")[0])
        except (OSError, ValueError):
            pass

        ctx.prefetch_stats = {"enable_prefetcher": enable_pf, "accessible": False, "count": 0}

        try:
            entries = [e for e in os.scandir(pf_dir) if e.is_file() and e.name.lower().endswith(".pf")]
        except PermissionError:
            return findings, self.make_status(
                state=STATE_PARTIAL_NO_ADMIN,
                message="Sem permissão para ler C:\\Windows\\Prefetch (execute como Administrador)",
                restricted_items=[r"C:\Windows\Prefetch"],
            )
        except FileNotFoundError:
            ctx.prefetch_stats["missing_dir"] = True
            return findings, self.make_status(
                state=STATE_OK,
                message="Pasta C:\\Windows\\Prefetch não encontrada",
            )

        ctx.prefetch_stats["accessible"] = True
        ctx.prefetch_stats["count"] = len(entries)

        oldest_mtime = None
        newest_mtime = None
        parsed_ok = 0

        for entry in entries:
            try:
                st = entry.stat()
                mt = st.st_mtime
                if oldest_mtime is None or mt < oldest_mtime:
                    oldest_mtime = mt
                if newest_mtime is None or mt > newest_mtime:
                    newest_mtime = mt
                fallback_iso = unix_to_iso(mt)
            except OSError:
                fallback_iso = None

            pf_name = entry.name
            # Formato padrão: EXECUTAVEL.EXE-HASH.pf
            stem_no_ext = pf_name[:-3]
            exe_from_name = stem_no_ext.rsplit("-", 1)[0] if "-" in stem_no_ext else stem_no_ext
            if ctx.is_self(path=exe_from_name):
                continue

            pf_data = parse_prefetch_file(entry.path)
            if pf_data is not None:
                parsed_ok += 1

            exe_label = (pf_data.executable_name if (pf_data and pf_data.executable_name) else exe_from_name)
            run_count = pf_data.run_count if pf_data else 0
            run_times = pf_data.last_run_times_utc if (pf_data and pf_data.last_run_times_utc) else ([fallback_iso] if fallback_iso else [])
            latest_ts = run_times[0] if run_times else fallback_iso
            ref_files = pf_data.referenced_files if pf_data else []

            # Descobre caminho completo do próprio executável dentro dos arquivos referenciados
            full_exe_path = ""
            exe_low = exe_label.lower()
            for rf in ref_files:
                if rf.lower().endswith("\\" + exe_low):
                    full_exe_path = normalize_device_path(rf, ctx.device_map)
                    break

            if full_exe_path and ctx.is_self(path=full_exe_path):
                continue

            hits = ctx.signatures.match_exe_name(exe_label, context=full_exe_path or pf_name)
            if full_exe_path:
                hits.extend(ctx.signatures.match_path(full_exe_path))
            hits = ctx.signatures.disambiguate_hits(hits, full_exe_path or pf_name)

            if hits:
                exists_note = ""
                if full_exe_path and len(full_exe_path) > 2 and full_exe_path[1] == ":":
                    exists_note = " [existe]" if os.path.exists(full_exe_path) else " [APAGADO]"
                rc_note = f"execuções={run_count}" if run_count > 0 else "execuções=?"
                times_note = f"últimas={', '.join(run_times[:3])}" if run_times else ""
                for h in hits:
                    is_gen = h.is_generic
                    w = 2 if is_gen else (11 if h.rule.domain != "contextual" else 2)
                    c = CONF_LOW if is_gen else (CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO)
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category="prefetch_execucao",
                            detail=f"{pf_name} -> {full_exe_path or exe_label}{exists_note} ({rc_note}; {times_note})",
                            weight=w,
                            confidence=c,
                            dedup_key=f"pf:{h.rule.name}:{pf_name.lower()}",
                            timestamp_utc=latest_ts,
                            path=full_exe_path or entry.path,
                            is_generic=is_gen,
                            extra={
                                "run_count": run_count,
                                "all_run_times_utc": run_times,
                                "pf_version": pf_data.version if pf_data else 0,
                                "compressed": pf_data.compressed if pf_data else False,
                            },
                        )
                    )

            # Inspeciona DLLs/arquivos referenciados (pega executável RENOMEADO que carregou DLL de emulador/cheat!)
            if ref_files:
                seen_ref_targets: set[str] = {h.rule.name for h in hits if not h.is_generic}
                for rf in ref_files:
                    norm_rf = normalize_device_path(rf, ctx.device_map)
                    if ctx.is_self(path=norm_rf):
                        continue
                    dll_hits = ctx.signatures.match_dll(norm_rf)
                    for dh in dll_hits:
                        if dh.rule.name in seen_ref_targets or dh.rule.domain == "contextual":
                            continue
                        seen_ref_targets.add(dh.rule.name)
                        findings.append(
                            Finding(
                                target=dh.rule.name,
                                domain=dh.rule.domain,
                                collector=self.name,
                                category="prefetch_dll_referenciada",
                                detail=f"{pf_name} carregou DLL '{os.path.basename(norm_rf)}' ({norm_rf}) — possível binário renomeado ou injeção!",
                                weight=10,
                                confidence=CONF_HIGH,
                                dedup_key=f"pf_dll:{dh.rule.name}:{pf_name.lower()}:{os.path.basename(norm_rf).lower()}",
                                timestamp_utc=latest_ts,
                                path=norm_rf,
                                extra={"pf_file": pf_name, "run_count": run_count},
                            )
                        )

        ctx.prefetch_stats["oldest_utc"] = unix_to_iso(oldest_mtime) if oldest_mtime else None
        ctx.prefetch_stats["newest_utc"] = unix_to_iso(newest_mtime) if newest_mtime else None
        ctx.prefetch_stats["oldest_unix"] = oldest_mtime
        ctx.prefetch_stats["parsed_ok"] = parsed_ok

        return findings, self.make_status(
            state=STATE_OK,
            items_checked=len(entries),
            findings_count=len(findings),
            message=f"{len(entries)} arquivos .pf analisados ({parsed_ok} descomprimidos/parseados)",
        )
