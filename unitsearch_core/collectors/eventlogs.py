"""Coletor [10]: Windows Event Logs (.evtx) via wevtutil qe /f:xml (independente de idioma)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CHEAT,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..signatures.cheats import ANTIFORENSICS_COMMAND_PATTERNS
from ..utils import normalize_device_path, run_subprocess_safe
from . import BaseCollector, ScanContext

_AF_CMD_RE = tuple((re.compile(p, re.IGNORECASE), desc) for p, desc in ANTIFORENSICS_COMMAND_PATTERNS)

# Serviços forenses monitorados no Event ID 7040 (alteração de tipo de inicialização)
_CRITICAL_FORENSIC_SERVICES = {
    "eventlog", "sysmain", "pcasvc", "dps", "diagtrack", "bam",
    "windefend", "dusmsvc", "mpssvc", "schedule",
}

CHANNELS: tuple[tuple[str, tuple[int, ...], bool], ...] = (
    ("System", (7045, 7040, 104, 20001, 20003), False),
    ("Security", (1102, 4616, 4697, 4688), True),
    ("Application", (1000, 1001, 1033, 1034, 11707, 11724), False),
    ("Microsoft-Windows-Windows Defender/Operational", (1116, 1117, 1118, 1119, 5001, 5007), False),
    ("Microsoft-Windows-TaskScheduler/Operational", (106, 140, 141), False),
    ("Microsoft-Windows-PowerShell/Operational", (4104,), False),
    ("Microsoft-Windows-Kernel-PnP/Configuration", (400, 410), False),
)


def _query_channel_xml(channel: str, event_ids: tuple[int, ...], days: int, max_events: int) -> tuple[str, list[ET.Element]]:
    id_expr = " or ".join(f"EventID={eid}" for eid in event_ids)
    ms = max(1, days) * 86400 * 1000
    xpath = f"*[System[({id_expr}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    rc, stdout, stderr = run_subprocess_safe(
        ["wevtutil", "qe", channel, f"/q:{xpath}", f"/c:{max_events}", "/rd:true", "/f:xml"],
        timeout=20,
        max_output_bytes=24 * 1024 * 1024,
    )
    if rc != 0:
        low_err = stderr.lower()
        if "acesso negado" in low_err or "access is denied" in low_err or "5" == stderr.strip():
            return "denied", []
        return "missing", []
    text = stdout.strip()
    if not text:
        return "ok", []
    # Remove caracteres de controle XML inválidos
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    wrapped = f"<Events>{clean}</Events>"
    try:
        root = ET.fromstring(wrapped)
        return "ok", list(root)
    except ET.ParseError:
        # Fallback: parse evento a evento
        elems: list[ET.Element] = []
        for chunk in re.findall(r"<Event\b.*?</Event>", clean, flags=re.DOTALL):
            try:
                elems.append(ET.fromstring(chunk))
            except ET.ParseError:
                continue
        return "ok", elems


def _extract_event_fields(ev: ET.Element) -> tuple[int, str, str, dict[str, str], list[str]]:
    eid = 0
    ts = ""
    provider = ""
    named: dict[str, str] = {}
    positional: list[str] = []
    for child in ev:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "System":
            for sc in child:
                st = sc.tag.rsplit("}", 1)[-1]
                if st == "EventID" and sc.text and sc.text.isdigit():
                    eid = int(sc.text)
                elif st == "TimeCreated":
                    raw_ts = sc.attrib.get("SystemTime", "")
                    if raw_ts:
                        # Normaliza fração de segundo para ISO-8601 Z
                        ts = raw_ts.split(".", 1)[0].rstrip("Z") + "Z"
                elif st == "Provider":
                    provider = sc.attrib.get("Name", "")
        elif tag in ("EventData", "UserData"):
            for dc in child.iter():
                if dc is child:
                    continue
                val = (dc.text or "").strip()
                if not val:
                    continue
                nm = dc.attrib.get("Name") or dc.tag.rsplit("}", 1)[-1]
                if nm != "Data":
                    named[nm] = val
                positional.append(val)
    return eid, ts, provider, named, positional


class EventLogsCollector(BaseCollector):
    name = "eventlogs"
    label = "Windows Event Logs (.evtx — System, Security, App, Defender, PS)"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []
        days = max(1, ctx.config.recent_days)
        max_ev = ctx.config.eventlog_max_per_channel

        for channel, eids, needs_admin in CHANNELS:
            if needs_admin and not ctx.is_admin:
                restricted.append(f"EventLog '{channel}' (IDs {','.join(map(str, eids))}) — requer Admin")
                continue
            status, events = _query_channel_xml(channel, eids, days=days, max_events=max_ev)
            if status == "denied":
                restricted.append(f"EventLog '{channel}' (acesso negado)")
                continue
            if status != "ok":
                continue

            for ev in events:
                checked += 1
                eid, ts, provider, named, pos = _extract_event_fields(ev)
                all_text = " | ".join(pos)
                if ctx.is_self(path=all_text):
                    continue

                # --- Eventos Anti-Forense ---
                if (channel == "System" and eid == 104) or (channel == "Security" and eid == 1102):
                    cleared_chan = named.get("Channel") or ("Security" if eid == 1102 else "?")
                    acct = named.get("SubjectUserName") or named.get("param1") or "?"
                    ctx.evtx_cleared_events.append({"channel": cleared_chan, "timestamp_utc": ts, "user": acct, "event_id": eid})
                    findings.append(
                        Finding(
                            target="Limpeza de Event Logs",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector=self.name,
                            category=f"evtx_limpo_{eid}",
                            detail=f"LOG LIMPO (Event ID {eid}): canal '{cleared_chan}' apagado por '{acct}'",
                            weight=15,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"evtx_clear:{eid}:{cleared_chan}:{ts}",
                            timestamp_utc=ts or None,
                        )
                    )
                    continue

                if channel == "Security" and eid == 4616:
                    prev_t = named.get("PreviousTime", "")
                    new_t = named.get("NewTime", "")
                    proc = named.get("ProcessName", "")
                    # Ignora sincronização automática legítima do svchost/W32Time quando diferença < 60s
                    if "svchost.exe" in proc.lower() and prev_t[:16] == new_t[:16]:
                        continue
                    ctx.clock_change_events.append({"prev": prev_t, "new": new_t, "proc": proc, "timestamp_utc": ts})
                    findings.append(
                        Finding(
                            target="Alteração de Relógio do Sistema",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector=self.name,
                            category="evtx_relogio_alterado",
                            detail=f"Relógio alterado (ID 4616): {prev_t} -> {new_t} (processo={proc or '?'})",
                            weight=10 if "svchost.exe" not in proc.lower() else 4,
                            confidence=CONF_HIGH if "svchost.exe" not in proc.lower() else CONF_MEDIUM,
                            dedup_key=f"clock:{ts}:{proc.lower()}",
                            timestamp_utc=ts or None,
                        )
                    )
                    continue

                if channel == "System" and eid == 7040:
                    svc = (named.get("param4") or named.get("param1") or "").lower()
                    new_mode = named.get("param3") or ""
                    if any(cs in svc for cs in _CRITICAL_FORENSIC_SERVICES) and any(
                        tok in new_mode.lower() for tok in ("disabled", "desativado", "desabilitado", "4")
                    ):
                        findings.append(
                            Finding(
                                target="Desativação de Serviço Forense",
                                domain=DOMAIN_ANTIFORENSICS,
                                collector=self.name,
                                category="evtx_servico_desativado",
                                detail=f"Serviço forense alterado (ID 7040): {all_text[:200]}",
                                weight=12,
                                confidence=CONF_HIGH,
                                dedup_key=f"evtx_7040:{svc}:{ts}",
                                timestamp_utc=ts or None,
                            )
                        )
                    continue

                if "Windows Defender" in channel:
                    if eid == 5001:
                        ctx.defender_tamper_events.append({"event_id": 5001, "timestamp_utc": ts})
                        findings.append(
                            Finding(
                                target="Windows Defender Desativado",
                                domain=DOMAIN_ANTIFORENSICS,
                                collector=self.name,
                                category="evtx_defender_off",
                                detail="Proteção em tempo real do Windows Defender foi desabilitada (Event ID 5001)",
                                weight=10,
                                confidence=CONF_HIGH,
                                dedup_key=f"def_5001:{ts[:13]}",
                                timestamp_utc=ts or None,
                            )
                        )
                        continue
                    if eid == 5007:
                        new_v = named.get("New Value", "") or all_text
                        if "exclusions\\" in new_v.lower() or "disablerealtimemonitoring" in new_v.lower():
                            ctx.defender_tamper_events.append({"event_id": 5007, "timestamp_utc": ts, "value": new_v[:180]})
                            findings.append(
                                Finding(
                                    target="Exclusões do Windows Defender",
                                    domain=DOMAIN_ANTIFORENSICS,
                                    collector=self.name,
                                    category="evtx_defender_config",
                                    detail=f"Alteração sensível no Defender (ID 5007): {new_v[:220]}",
                                    weight=8,
                                    confidence=CONF_MEDIUM,
                                    dedup_key=f"def_5007:{new_v[:120].lower()}",
                                    timestamp_utc=ts or None,
                                )
                            )
                        continue
                    if eid in (1116, 1117, 1118, 1119):
                        threat = named.get("Threat Name", "")
                        tpath = named.get("Path", "")
                        if any(k in threat.lower() for k in ("hacktool", "cheat", "injector", "pua", "keygen", "riskware", "gamehack", "trojan", "bypass")):
                            findings.append(
                                Finding(
                                    target=f"Detecção Windows Defender ({threat[:50]})",
                                    domain=DOMAIN_CHEAT if any(x in threat.lower() for x in ("hacktool", "cheat", "gamehack", "injector")) else DOMAIN_ANTIFORENSICS,
                                    collector=self.name,
                                    category=f"evtx_defender_{eid}",
                                    detail=f"Defender ID {eid}: ameaça='{threat}' caminho='{tpath[:180]}'",
                                    weight=9,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"def_det:{threat.lower()}:{tpath[:100].lower()}",
                                    timestamp_utc=ts or None,
                                    path=tpath or None,
                                )
                            )
                        # Também testa assinaturas
                        for h in ctx.signatures.match_text(f"{threat} {tpath}"):
                            if h.is_generic:
                                continue
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category=f"evtx_defender_{eid}",
                                    detail=f"Defender ID {eid}: '{threat}' -> {tpath[:180]}",
                                    weight=10,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"def_sig:{h.rule.name}:{tpath[:100].lower()}",
                                    timestamp_utc=ts or None,
                                    path=tpath or None,
                                )
                            )
                        continue

                # --- PowerShell ScriptBlock 4104 ---
                if "PowerShell" in channel and eid == 4104:
                    script = named.get("ScriptBlockText", "") or all_text
                    for rx, desc in _AF_CMD_RE:
                        if rx.search(script):
                            findings.append(
                                Finding(
                                    target="Comandos Anti-Forense",
                                    domain=DOMAIN_ANTIFORENSICS,
                                    collector=self.name,
                                    category="evtx_ps_4104",
                                    detail=f"PowerShell ScriptBlock 4104 ({desc}): {script[:200].replace(chr(10), ' ')}",
                                    weight=13,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"ps4104:{desc}:{ts[:16]}",
                                    timestamp_utc=ts or None,
                                )
                            )
                    continue

                # --- Instalação de serviço/driver (System 7045 / Security 4697) ---
                if (channel == "System" and eid == 7045) or (channel == "Security" and eid == 4697):
                    sname = named.get("ServiceName", "")
                    spath = normalize_device_path(named.get("ImagePath") or named.get("ServiceFileName") or "", ctx.device_map)
                    hits = ctx.signatures.match_service(sname, sname, spath)
                    for h in hits:
                        if h.rule.name.startswith("Driver Interception") and sname.lower() in ("keyboard", "mouse"):
                            if "keyboard.sys" not in spath.lower() and "mouse.sys" not in spath.lower() and "interception" not in spath.lower():
                                continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category=f"evtx_servico_instalado_{eid}",
                                detail=f"Serviço/driver instalado (ID {eid}): '{sname}' -> {spath}",
                                weight=12 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"evtx_svc:{h.rule.name}:{sname.lower()}",
                                timestamp_utc=ts or None,
                                path=spath or None,
                            )
                        )
                    continue

                # --- Process creation 4688 ---
                if channel == "Security" and eid == 4688:
                    np = named.get("NewProcessName", "")
                    cl = named.get("CommandLine", "")
                    if ctx.is_self(path=np):
                        continue
                    hits = ctx.signatures.match_path(np) + (ctx.signatures.match_text(cl) if cl else [])
                    for h in ctx.signatures.disambiguate_hits(hits, f"{np} {cl}"):
                        if h.is_generic or h.rule.domain == "contextual":
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="evtx_processo_4688",
                                detail=f"Execução auditada (ID 4688): {np} {cl[:140]}".strip(),
                                weight=11,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"evtx_4688:{h.rule.name}:{np.lower()}",
                                timestamp_utc=ts or None,
                                path=np or None,
                            )
                        )
                    continue

                # --- Application (MSI 1033/1034/11707/11724, AppCrash 1000/1001), TaskScheduler, PnP ---
                if not all_text:
                    continue
                for h in ctx.signatures.match_text(all_text):
                    if h.is_generic:
                        continue
                    cat = f"evtx_{channel.split('/')[-1].lower()}_{eid}"
                    if channel == "Application" and eid in (1033, 1034, 11707, 11724):
                        cat = "evtx_msi_uninstall" if eid in (1034, 11724) else "evtx_msi_install"
                    elif channel == "Application" and eid in (1000, 1001):
                        cat = "evtx_app_crash"
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category=cat,
                            detail=f"{channel} ID {eid} ({provider}): {all_text[:220]}",
                            weight=9 if h.rule.domain != "contextual" else 2,
                            confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                            dedup_key=f"evtx:{cat}:{h.rule.name}:{h.matched_token.lower()}",
                            timestamp_utc=ts or None,
                        )
                    )

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} eventos (.evtx, últimos {days} dias) analisados",
            restricted_items=restricted,
        )
