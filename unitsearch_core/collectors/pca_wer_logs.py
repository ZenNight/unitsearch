"""Coletor [9]: Logs internos do Windows — PCA (Win11), WER, CrashDumps, SetupAPI, MPLog, PSReadLine e Tasks."""

from __future__ import annotations

import glob
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..signatures.cheats import ANTIFORENSICS_COMMAND_PATTERNS
from ..utils import unix_to_iso
from . import BaseCollector, ScanContext

_AF_CMD_RE = tuple((re.compile(p, re.IGNORECASE), desc) for p, desc in ANTIFORENSICS_COMMAND_PATTERNS)
_SETUPAPI_BOOT_RE = re.compile(r"^>>>\s+\[Boot Session:\s*(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})", re.IGNORECASE)
_PCA_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})")


def _parse_pca_ts(raw: str) -> str | None:
    m = _PCA_TS_RE.search(raw or "")
    if not m:
        return None
    try:
        dt = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _read_text_auto(path: str, max_bytes: int = 8 * 1024 * 1024) -> str:
    with open(path, "rb") as f:
        raw = f.read(max_bytes)
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="replace")
    # Heurística UTF-16LE sem BOM (PcaGeneralDb0.txt do Win11!)
    sample = raw[:256]
    if len(sample) >= 8 and sample[1::2].count(0) > len(sample) // 4:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


class PcaWerLogsCollector(BaseCollector):
    name = "pca_wer_logs"
    label = "Logs internos (PCA Win11, WER, SetupAPI, MPLog, PSReadLine, Tasks)"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []
        windir = os.environ.get("WINDIR", r"C:\Windows")
        progdata = os.environ.get("ProgramData", r"C:\ProgramData")
        localapp = os.environ.get("LOCALAPPDATA", "")
        appdata = os.environ.get("APPDATA", "")

        # 1. Windows 11 PCA (Program Compatibility Assistant)
        pca_dir = os.path.join(windir, "appcompat", "pca")
        if os.path.isdir(pca_dir):
            for fname in ("PcaAppLaunchDic.txt", "PcaGeneralDb0.txt", "PcaGeneralDb1.txt", "PcaExtendedDic.txt"):
                fpath = os.path.join(pca_dir, fname)
                if not os.path.exists(fpath):
                    continue
                try:
                    content = _read_text_auto(fpath)
                except PermissionError:
                    restricted.append(fpath)
                    continue
                except OSError:
                    continue
                for line in content.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    checked += 1
                    parts = [p.strip() for p in line.split("|")]
                    if fname == "PcaAppLaunchDic.txt" and len(parts) >= 2:
                        exe_p = parts[0]
                        ts = _parse_pca_ts(parts[1])
                        if ctx.is_self(path=exe_p):
                            continue
                        hits = ctx.signatures.match_path(exe_p)
                        for h in hits:
                            is_gen = h.is_generic
                            ex = "existe" if os.path.exists(exe_p) else "APAGADO"
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="pca_launch",
                                    detail=f"PCA Win11 ({fname}): {exe_p} [{ex}]",
                                    weight=2 if is_gen else (11 if h.rule.domain != "contextual" else 2),
                                    confidence=CONF_LOW if is_gen else (CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO),
                                    dedup_key=f"pca:{h.rule.name}:{exe_p.lower()}",
                                    timestamp_utc=ts,
                                    path=exe_p,
                                    is_generic=is_gen,
                                )
                            )
                    else:
                        # PcaGeneralDb0.txt: Runtime|Status|ExePath|Description|Company|Version|ProgramId|...
                        ts = _parse_pca_ts(parts[0]) if parts else None
                        exe_p = parts[2] if len(parts) > 2 else ""
                        desc_company = " ".join(parts[3:5]) if len(parts) > 4 else line
                        if ctx.is_self(path=exe_p or line):
                            continue
                        hits = (ctx.signatures.match_path(exe_p) if exe_p else []) + ctx.signatures.match_text(desc_company)
                        for h in ctx.signatures.disambiguate_hits(hits, f"{exe_p} {desc_company}"):
                            if h.is_generic:
                                continue
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="pca_db",
                                    detail=f"PCA DB ({fname}): {exe_p} ({desc_company[:120]})",
                                    weight=10 if h.rule.domain != "contextual" else 2,
                                    confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"pcadb:{h.rule.name}:{(exe_p or desc_company[:60]).lower()}",
                                    timestamp_utc=ts,
                                    path=exe_p or None,
                                )
                            )

        # 2. Windows Error Reporting (WER Report.wer) + CrashDumps
        wer_roots = [
            os.path.join(progdata, "Microsoft", "Windows", "WER", "ReportArchive"),
            os.path.join(progdata, "Microsoft", "Windows", "WER", "ReportQueue"),
        ]
        if localapp:
            wer_roots.extend([
                os.path.join(localapp, "Microsoft", "Windows", "WER", "ReportArchive"),
                os.path.join(localapp, "Microsoft", "Windows", "WER", "ReportQueue"),
            ])
        for wr in wer_roots:
            if not os.path.isdir(wr):
                continue
            try:
                subdirs = list(os.scandir(wr))
            except OSError:
                continue
            for sd in subdirs[:400]:
                if not sd.is_dir():
                    continue
                rw = os.path.join(sd.path, "Report.wer")
                if not os.path.isfile(rw):
                    continue
                checked += 1
                try:
                    txt = _read_text_auto(rw, max_bytes=256 * 1024)
                    ts = unix_to_iso(os.path.getmtime(rw))
                except OSError:
                    continue
                app_name = ""
                app_path = ""
                for ln in txt.splitlines():
                    if ln.startswith("AppName="):
                        app_name = ln.split("=", 1)[1].strip()
                    elif ln.startswith("AppPath="):
                        app_path = ln.split("=", 1)[1].strip()
                    elif ln.startswith("LoadedModule["):
                        mod_p = ln.split("=", 1)[1].strip()
                        for dh in ctx.signatures.match_dll(mod_p):
                            if dh.rule.domain == "contextual":
                                continue
                            findings.append(
                                Finding(
                                    target=dh.rule.name,
                                    domain=dh.rule.domain,
                                    collector=self.name,
                                    category="wer_crash_dll",
                                    detail=f"Crash WER de '{app_name}' tinha DLL '{mod_p}' carregada",
                                    weight=8,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"wer_dll:{dh.rule.name}:{app_name.lower()}:{os.path.basename(mod_p).lower()}",
                                    timestamp_utc=ts,
                                    path=mod_p,
                                )
                            )
                if ctx.is_self(path=app_path or app_name):
                    continue
                hits = (ctx.signatures.match_path(app_path) if app_path else []) + (ctx.signatures.match_exe_name(app_name, context=app_path) if app_name else [])
                for h in ctx.signatures.disambiguate_hits(hits, f"{app_name} {app_path}"):
                    if h.is_generic:
                        continue
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category="wer_crash",
                            detail=f"Relatório de crash WER: {app_name} -> {app_path or sd.name}",
                            weight=9 if h.rule.domain != "contextual" else 2,
                            confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                            dedup_key=f"wer:{h.rule.name}:{(app_path or app_name).lower()}",
                            timestamp_utc=ts,
                            path=app_path or rw,
                        )
                    )

        if localapp:
            cd_dir = os.path.join(localapp, "CrashDumps")
            if os.path.isdir(cd_dir):
                try:
                    for e in os.scandir(cd_dir):
                        checked += 1
                        if e.is_file() and e.name.lower().endswith(".dmp"):
                            exe_part = e.name.split(".dmp", 1)[0].rsplit(".", 1)[0]
                            for h in ctx.signatures.match_exe_name(exe_part):
                                if h.is_generic:
                                    continue
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="crash_dump",
                                        detail=f"CrashDump encontrado: {e.path}",
                                        weight=9,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"dmp:{h.rule.name}:{exe_part.lower()}",
                                        timestamp_utc=unix_to_iso(e.stat().st_mtime),
                                        path=e.path,
                                    )
                                )
                except OSError:
                    pass

        # 3. SetupAPI (C:\Windows\INF\setupapi.dev.log — histórico de instalação de drivers/USB)
        setupapi_path = os.path.join(windir, "INF", "setupapi.dev.log")
        if os.path.isfile(setupapi_path):
            try:
                cur_boot_ts = None
                with open(setupapi_path, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith(">>>  [Boot Session:"):
                            m = _SETUPAPI_BOOT_RE.match(line)
                            if m:
                                try:
                                    dt = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
                                    cur_boot_ts = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                                except ValueError:
                                    pass
                            continue
                        if not (line.startswith(">>>  [Device Install") or line.startswith(">>>  [SetupImportDriverPackage") or "Driver Package" in line or ".inf" in line.lower() or ".sys" in line.lower()):
                            continue
                        checked += 1
                        low = line.lower()
                        if not any(k in low for k in (
                            "bstk", "bluestacks", "ldvbox", "ld9box", "noxdrv", "memudrv", "nemudrv",
                            "mumudrv", "aow_drv", "titandrv", "interception", "oblita", "vigembus",
                            "vjoy", "hidhide", "rewasd", "adb", "vbox", "vmware", "dbk64", "kprocesshacker",
                        )):
                            continue
                        for h in ctx.signatures.match_text(line):
                            if h.is_generic:
                                continue
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="setupapi_driver",
                                    detail=f"SetupAPI driver log: {line.strip()[:220]}",
                                    weight=8 if h.rule.domain != "contextual" else 2,
                                    confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"setupapi:{h.rule.name}:{h.matched_token.lower()}",
                                    timestamp_utc=cur_boot_ts,
                                    path=setupapi_path,
                                )
                            )
            except PermissionError:
                restricted.append(setupapi_path)
            except OSError:
                pass

        # 4. Windows Defender MPLog (detecções/exclusões gravadas pelo serviço Defender)
        mp_glob = os.path.join(progdata, "Microsoft", "Windows Defender", "Support", "MPLog-*.log")
        for mp_file in sorted(glob.glob(mp_glob), reverse=True)[:3]:
            try:
                content = _read_text_auto(mp_file, max_bytes=4 * 1024 * 1024)
            except PermissionError:
                restricted.append(mp_file)
                continue
            except OSError:
                continue
            for line in content.splitlines():
                if not any(k in line for k in ("DETECTION", "Detection", "Threat", "Exclusion", "HackTool", "Cheat")):
                    continue
                checked += 1
                if ctx.is_self(path=line):
                    continue
                for h in ctx.signatures.match_text(line):
                    if h.is_generic:
                        continue
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category="defender_mplog",
                            detail=f"Defender MPLog ({os.path.basename(mp_file)}): {line.strip()[:240]}",
                            weight=8,
                            confidence=CONF_HIGH,
                            dedup_key=f"mplog:{h.rule.name}:{line.strip()[:100].lower()}",
                            path=mp_file,
                        )
                    )

        # 5. PowerShell ConsoleHost_history.txt (comandos anti-forense e downloads suspeitos!)
        if appdata:
            ps_hist = os.path.join(appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
            if os.path.isfile(ps_hist):
                try:
                    ps_ts = unix_to_iso(os.path.getmtime(ps_hist))
                    with open(ps_hist, "r", encoding="utf-8", errors="replace") as f:
                        for lineno, raw_ln in enumerate(f, 1):
                            ln = raw_ln.strip()
                            if not ln or ctx.is_self(path=ln):
                                continue
                            checked += 1
                            for rx, desc in _AF_CMD_RE:
                                if rx.search(ln):
                                    findings.append(
                                        Finding(
                                            target="Comandos Anti-Forense",
                                            domain=DOMAIN_ANTIFORENSICS,
                                            collector=self.name,
                                            category="powershell_antiforense",
                                            detail=f"PSReadLine L{lineno} ({desc}): {ln[:220]}",
                                            weight=12,
                                            confidence=CONF_HIGH,
                                            dedup_key=f"ps_af:{desc}:{ln[:100].lower()}",
                                            timestamp_utc=ps_ts,
                                            path=ps_hist,
                                        )
                                    )
                            for h in ctx.signatures.match_text(ln):
                                if h.is_generic or h.rule.domain == "contextual":
                                    continue
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="powershell_history",
                                        detail=f"PSReadLine L{lineno}: {ln[:220]}",
                                        weight=6,
                                        confidence=CONF_MEDIUM,
                                        dedup_key=f"ps_hit:{h.rule.name}:{ln[:100].lower()}",
                                        timestamp_utc=ps_ts,
                                        path=ps_hist,
                                    )
                                )
                except OSError:
                    pass

        # 6. Scheduled Tasks XML (C:\Windows\System32\Tasks)
        tasks_dir = os.path.join(windir, "System32", "Tasks")
        if os.path.isdir(tasks_dir):
            for cur, dirs, files in os.walk(tasks_dir, onerror=lambda _e: None):
                # Pula árvore gigante interna da Microsoft (mantém raiz e pastas de terceiros)
                rel = os.path.relpath(cur, tasks_dir).lower()
                if rel == "microsoft":
                    dirs[:] = []
                    continue
                for fn in files:
                    tp = os.path.join(cur, fn)
                    checked += 1
                    try:
                        raw_xml = _read_text_auto(tp, max_bytes=128 * 1024)
                        root = ET.fromstring(raw_xml)
                    except (PermissionError, OSError, ET.ParseError):
                        continue
                    cmds: list[str] = []
                    for el in root.iter():
                        tag = el.tag.rsplit("}", 1)[-1]
                        if tag in ("Command", "Arguments", "URI", "Author") and el.text:
                            cmds.append(el.text.strip())
                    joined = " ".join(cmds)
                    if not joined or ctx.is_self(path=joined):
                        continue
                    t_ts = unix_to_iso(os.path.getmtime(tp))
                    for h in ctx.signatures.match_text(f"{fn} {joined}"):
                        if h.is_generic:
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="scheduled_task",
                                detail=f"Tarefa agendada '{fn}': {joined[:220]}",
                                weight=8 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"task:{h.rule.name}:{fn.lower()}",
                                timestamp_utc=t_ts,
                                path=tp,
                            )
                        )
                    for rx, desc in _AF_CMD_RE:
                        if rx.search(joined):
                            findings.append(
                                Finding(
                                    target="Comandos Anti-Forense",
                                    domain=DOMAIN_ANTIFORENSICS,
                                    collector=self.name,
                                    category="task_antiforense",
                                    detail=f"Tarefa agendada '{fn}' ({desc}): {joined[:200]}",
                                    weight=14,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"task_af:{fn.lower()}",
                                    timestamp_utc=t_ts,
                                    path=tp,
                                )
                            )

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} linhas/relatórios em PCA, WER, SetupAPI, MPLog, PSReadLine e Tasks analisados",
            restricted_items=restricted,
        )
