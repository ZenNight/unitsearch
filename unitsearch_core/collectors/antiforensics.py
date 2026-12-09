"""Coletor [14]: Auditoria Anti-Forense e Integridade do Ambiente."""

from __future__ import annotations

import winreg

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CONTEXTUAL,
    Finding,
    STATE_OK,
)
from ..utils import format_duration_human, parse_iso_utc
from ..win32_api import get_uptime_seconds
from . import BaseCollector, ScanContext

CRITICAL_SERVICES: tuple[tuple[str, str], ...] = (
    ("eventlog", "Windows Event Log (registro de eventos do sistema)"),
    ("sysmain", "SysMain / Superfetch (alimenta Prefetch)"),
    ("pcasvc", "Program Compatibility Assistant (alimenta logs PCA Win11)"),
    ("dps", "Diagnostic Policy Service"),
    ("diagtrack", "Connected User Experiences and Telemetry"),
    ("dusmsvc", "Data Usage / SRUM"),
)

VM_BIOS_TOKENS = (
    "virtualbox", "vbox", "vmware", "qemu", "bochs", "xen", "parallels", "innotek", "kvm",
)


class AntiForensicsCollector(BaseCollector):
    name = "antiforensics"
    label = "Integridade do sistema e sinais anti-forense"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0

        # 1. Uptime muito baixo (reboot imediato antes da telagem limpa memória/DNS/parte dos logs voláteis)
        uptime_s = get_uptime_seconds()
        checked += 1
        if 0 < uptime_s < 300:
            findings.append(
                Finding(
                    target="Reinicialização Recente (Uptime Baixo)",
                    domain=DOMAIN_ANTIFORENSICS,
                    collector=self.name,
                    category="uptime_muito_baixo",
                    detail=f"Sistema iniciado há apenas {format_duration_human(uptime_s)} (pode limpar memória/processos/DNS antes da auditoria)",
                    weight=8,
                    confidence=CONF_MEDIUM,
                    dedup_key="af:uptime_5m",
                    extra={"uptime_seconds": uptime_s},
                )
            )
        elif 300 <= uptime_s < 900:
            findings.append(
                Finding(
                    target="Reinicialização Recente (Uptime Baixo)",
                    domain=DOMAIN_CONTEXTUAL,
                    collector=self.name,
                    category="uptime_baixo",
                    detail=f"Sistema iniciado há {format_duration_human(uptime_s)} (< 15 min)",
                    weight=3,
                    confidence=CONF_INFO,
                    dedup_key="af:uptime_15m",
                    extra={"uptime_seconds": uptime_s},
                )
            )

        # 2. Serviços forenses parados ou desabilitados
        for svc_key, desc in CRITICAL_SERVICES:
            checked += 1
            st = ctx.services_state_map.get(svc_key, "")
            start_type = None
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    f"SYSTEM\\CurrentControlSet\\Services\\{svc_key}",
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    start_type = int(winreg.QueryValueEx(k, "Start")[0])
            except (OSError, ValueError):
                pass

            if start_type == 4:  # SERVICE_DISABLED
                # SysMain/DiagTrack são às vezes desativados por packs de "otimização Windows" — peso calibrado!
                is_core = svc_key in ("eventlog", "pcasvc", "dps")
                findings.append(
                    Finding(
                        target="Serviço Forense Desabilitado",
                        domain=DOMAIN_ANTIFORENSICS,
                        collector=self.name,
                        category="servico_forense_desabilitado",
                        detail=f"Serviço '{svc_key}' ({desc}) está DESABILITADO (Start=4, estado={st or '?'})",
                        weight=11 if is_core else 5,
                        confidence=CONF_HIGH if is_core else CONF_MEDIUM,
                        dedup_key=f"af:svc_disabled:{svc_key}",
                    )
                )
            elif st == "STOPPED" and svc_key in ("eventlog", "pcasvc", "dps", "sysmain"):
                findings.append(
                    Finding(
                        target="Serviço Forense Parado",
                        domain=DOMAIN_ANTIFORENSICS,
                        collector=self.name,
                        category="servico_forense_parado",
                        detail=f"Serviço '{svc_key}' ({desc}) está PARADO no momento",
                        weight=8 if svc_key in ("eventlog", "pcasvc") else 4,
                        confidence=CONF_HIGH if svc_key == "eventlog" else CONF_MEDIUM,
                        dedup_key=f"af:svc_stopped:{svc_key}",
                    )
                )

        # 3. Prefetch desabilitado ou recém-esvaziado
        pf_stats = ctx.prefetch_stats or {}
        enable_pf = pf_stats.get("enable_prefetcher")
        checked += 1
        if enable_pf == 0:
            findings.append(
                Finding(
                    target="Prefetch Desabilitado / Limpo",
                    domain=DOMAIN_ANTIFORENSICS,
                    collector=self.name,
                    category="prefetch_desabilitado",
                    detail="EnablePrefetcher=0 no Registro (Windows não grava histórico de execução .pf)",
                    weight=9,
                    confidence=CONF_HIGH,
                    dedup_key="af:prefetch_disabled",
                )
            )
        if pf_stats.get("accessible"):
            cnt = int(pf_stats.get("count", 0))
            oldest_u = pf_stats.get("oldest_unix")
            if cnt == 0:
                findings.append(
                    Finding(
                        target="Prefetch Desabilitado / Limpo",
                        domain=DOMAIN_ANTIFORENSICS,
                        collector=self.name,
                        category="prefetch_vazio",
                        detail="Pasta C:\\Windows\\Prefetch está completamente VAZIA (forte indício de limpeza!)",
                        weight=13,
                        confidence=CONF_DEFINITIVE,
                        dedup_key="af:prefetch_empty",
                    )
                )
            elif cnt < 15 and oldest_u:
                age_min = (ctx.now_utc.timestamp() - oldest_u) / 60.0
                if age_min < 60:
                    findings.append(
                        Finding(
                            target="Prefetch Desabilitado / Limpo",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector=self.name,
                            category="prefetch_recem_limpo",
                            detail=f"Apenas {cnt} arquivos .pf em Prefetch e o mais antigo tem {age_min:.0f} min (possível limpeza recente)",
                            weight=11,
                            confidence=CONF_HIGH,
                            dedup_key="af:prefetch_wiped_recent",
                        )
                    )

        # 4. Windows Defender desabilitado via política de Registro
        checked += 1
        for dpath, vname, desc in (
            (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "Política DisableAntiSpyware=1"),
            (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "Política DisableRealtimeMonitoring=1"),
            (r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "Proteção em tempo real do Defender desativada"),
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, dpath, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    val = int(winreg.QueryValueEx(k, vname)[0])
                    if val == 1:
                        findings.append(
                            Finding(
                                target="Windows Defender Desativado",
                                domain=DOMAIN_ANTIFORENSICS,
                                collector=self.name,
                                category="defender_reg_disabled",
                                detail=f"{desc} (HKLM\\{dpath}\\{vname}=1)",
                                weight=8,
                                confidence=CONF_MEDIUM,
                                dedup_key=f"af:def_reg:{vname.lower()}",
                            )
                        )
            except (OSError, ValueError):
                pass

        # 5. Verificação de VM aninhada (detecta se o auditado está rodando a telagem dentro de uma VM limpa!)
        checked += 1
        bios_vals: list[str] = []
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as k:
                for bn in ("SystemManufacturer", "SystemProductName", "BIOSVendor", "BaseBoardManufacturer"):
                    try:
                        bios_vals.append(str(winreg.QueryValueEx(k, bn)[0]))
                    except OSError:
                        pass
        except OSError:
            pass
        joined_bios = " | ".join(bios_vals)
        low_bios = joined_bios.lower()
        if any(tok in low_bios for tok in VM_BIOS_TOKENS):
            findings.append(
                Finding(
                    target="Ambiente Virtualizado (VM Detectada)",
                    domain=DOMAIN_ANTIFORENSICS,
                    collector=self.name,
                    category="ambiente_vm_aninhada",
                    detail=f"Esta máquina Windows parece rodar dentro de uma VM: {joined_bios}",
                    weight=12,
                    confidence=CONF_HIGH,
                    dedup_key="af:nested_vm",
                )
            )

        # 6. Timestomping / datas futuras nos achados já coletados
        future_hits = 0
        for f in ctx.all_findings_so_far:
            dt = parse_iso_utc(f.timestamp_utc)
            if dt and (dt - ctx.now_utc).total_seconds() > 86400:
                future_hits += 1
        if future_hits > 0:
            findings.append(
                Finding(
                    target="Anomalia de Timestamp (Data Futura)",
                    domain=DOMAIN_ANTIFORENSICS,
                    collector=self.name,
                    category="timestamp_futuro",
                    detail=f"{future_hits} artefato(s) com timestamp superior à data atual do sistema (possível alteração de relógio/timestomping)",
                    weight=8,
                    confidence=CONF_MEDIUM,
                    dedup_key="af:future_ts",
                )
            )

        # 7. Volume alto de arquivos apagados na Lixeira nas últimas 24h (informativo)
        if ctx.recycle_recent_count >= 15:
            findings.append(
                Finding(
                    target="Exclusão Recente em Massa na Lixeira",
                    domain=DOMAIN_CONTEXTUAL,
                    collector=self.name,
                    category="lixeira_atividade_24h",
                    detail=f"{ctx.recycle_recent_count} arquivos enviados à Lixeira nas últimas 24h",
                    weight=3,
                    confidence=CONF_INFO,
                    dedup_key="af:recycle_burst",
                )
            )

        return findings, self.make_status(
            state=STATE_OK,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} checagens anti-forense e integridade (uptime={format_duration_human(uptime_s)})",
        )
