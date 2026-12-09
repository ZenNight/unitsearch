"""Coletor [7]: Explorer MRUs, ShellBags (BagMRU), USB/ADB e Exclusões do Windows Defender."""

from __future__ import annotations

import re
import winreg
from typing import Any

from ..models import (
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CONTEXTUAL,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..parsers.shellbags import parse_shell_item_name
from ..signatures.cheats import ANTIFORENSICS_COMMAND_PATTERNS
from ..utils import filetime_to_iso
from . import BaseCollector, ScanContext

_AF_CMD_RE = tuple((re.compile(p, re.IGNORECASE), desc) for p, desc in ANTIFORENSICS_COMMAND_PATTERNS)


def _extract_utf16_strings(blob: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    n = len(blob)
    i = 0
    while i + 2 <= n:
        ch = blob[i] | (blob[i + 1] << 8)
        i += 2
        if 0x20 <= ch <= 0x7E or (0xC0 <= ch <= 0x024F):
            cur.append(chr(ch))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur).strip())
            cur = []
    if len(cur) >= min_len:
        out.append("".join(cur).strip())
    return out


class RegistryShellCollector(BaseCollector):
    name = "registry_shell"
    label = "Registro: MRUs, ShellBags, dispositivos USB/ADB e exclusões do Defender"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []

        def _check_text(txt: str, category: str, ts: str | None = None, weight: int = 5, conf: str = CONF_MEDIUM) -> None:
            if not txt or ctx.is_self(path=txt):
                return
            for h in ctx.signatures.match_text(txt):
                if h.is_generic:
                    continue
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category=category,
                        detail=f"[{category}] {txt[:260]}",
                        weight=weight if h.rule.domain != "contextual" else 1,
                        confidence=conf if h.rule.domain != "contextual" else CONF_INFO,
                        dedup_key=f"{category}:{h.rule.name}:{txt[:160].lower()}",
                        timestamp_utc=ts,
                    )
                )

        # 1. RunMRU (Win+R) e TypedPaths
        for sub, cat in (
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", "run_mru"),
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", "typed_paths"),
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as k:
                    ts = filetime_to_iso(winreg.QueryInfoKey(k)[2])
                    i = 0
                    while True:
                        try:
                            vn, vd, _ = winreg.EnumValue(k, i)
                            i += 1
                        except OSError:
                            break
                        if vn.lower() == "mrulist" or not isinstance(vd, str):
                            continue
                        checked += 1
                        clean = vd[:-2] if vd.endswith("\\1") else vd
                        _check_text(clean, cat, ts=ts, weight=6, conf=CONF_HIGH)
                        for rx, desc in _AF_CMD_RE:
                            if rx.search(clean):
                                findings.append(
                                    Finding(
                                        target="Comandos Anti-Forense",
                                        domain=DOMAIN_ANTIFORENSICS,
                                        collector=self.name,
                                        category="runmru_antiforense",
                                        detail=f"Win+R {desc}: {clean[:220]}",
                                        weight=12,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"af_runmru:{clean[:120].lower()}",
                                        timestamp_utc=ts,
                                    )
                                )
            except OSError:
                pass

        # 2. WordWheelQuery (pesquisas no Explorer)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery") as k:
                ts = filetime_to_iso(winreg.QueryInfoKey(k)[2])
                i = 0
                while True:
                    try:
                        vn, vd, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if not vn.isdigit() or not isinstance(vd, (bytes, bytearray)):
                        continue
                    checked += 1
                    query = bytes(vd).decode("utf-16-le", errors="ignore").rstrip("\x00").strip()
                    _check_text(query, "explorer_search", ts=ts, weight=3, conf=CONF_MEDIUM)
        except OSError:
            pass

        # 3. RecentDocs / ComDlg32 (CIDSizeMRU, OpenSavePidlMRU, LastVisitedPidlMRU)
        mru_trees = (
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs", "recent_docs"),
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\CIDSizeMRU", "comdlg_cid"),
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU", "comdlg_lastvisited"),
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU", "comdlg_opensave"),
        )
        for base, cat in mru_trees:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as root_k:
                    stack: list[tuple[Any, str]] = [(root_k, base)]
                    visited = 0
                    while stack and visited < 150:
                        k, kpath = stack.pop()
                        visited += 1
                        try:
                            ts = filetime_to_iso(winreg.QueryInfoKey(k)[2])
                            vi = 0
                            while True:
                                try:
                                    vn, vd, _ = winreg.EnumValue(k, vi)
                                    vi += 1
                                except OSError:
                                    break
                                if not vn.isdigit() or not isinstance(vd, (bytes, bytearray)):
                                    continue
                                checked += 1
                                for s in _extract_utf16_strings(bytes(vd), min_len=4):
                                    _check_text(s, cat, ts=ts, weight=5, conf=CONF_MEDIUM)
                            si = 0
                            while si < 80:
                                try:
                                    sn = winreg.EnumKey(k, si)
                                    si += 1
                                    stack.append((winreg.OpenKey(k, sn), f"{kpath}\\{sn}"))
                                except OSError:
                                    break
                        finally:
                            if k is not root_k:
                                winreg.CloseKey(k)
            except OSError:
                continue

        # 4. ShellBags (BagMRU — prova pastas abertas no Explorer mesmo deletadas ou em USB!)
        bag_bases = (
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
            r"Software\Microsoft\Windows\Shell\BagMRU",
        )
        sb_nodes_budget = 4000
        for bag_base in bag_bases:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, bag_base) as root_k:
                    stack_sb: list[tuple[Any, str, int]] = [(root_k, "", 0)]
                    while stack_sb and sb_nodes_budget > 0:
                        k, prefix, depth = stack_sb.pop()
                        sb_nodes_budget -= 1
                        try:
                            if depth > 12:
                                continue
                            ts = filetime_to_iso(winreg.QueryInfoKey(k)[2])
                            slot_names: dict[str, str] = {}
                            vi = 0
                            while True:
                                try:
                                    vn, vd, vtype = winreg.EnumValue(k, vi)
                                    vi += 1
                                except OSError:
                                    break
                                if vn.isdigit() and vtype == winreg.REG_BINARY and isinstance(vd, (bytes, bytearray)):
                                    checked += 1
                                    seg = parse_shell_item_name(bytes(vd))
                                    if seg:
                                        full = (prefix.rstrip("\\") + "\\" + seg.lstrip("\\")) if prefix else seg
                                        slot_names[vn] = full
                                        if not ctx.is_self(path=full):
                                            hits = ctx.signatures.match_basename(seg.rstrip("\\"), full_context=full)
                                            for h in hits:
                                                if h.is_generic:
                                                    continue
                                                findings.append(
                                                    Finding(
                                                        target=h.rule.name,
                                                        domain=h.rule.domain,
                                                        collector=self.name,
                                                        category="shellbag",
                                                        detail=f"Pasta aberta no Explorer (ShellBag): {full}",
                                                        weight=7 if h.rule.domain != "contextual" else 1,
                                                        confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                                        dedup_key=f"sb:{h.rule.name}:{full.lower()}",
                                                        timestamp_utc=ts,
                                                        path=full,
                                                    )
                                                )
                            for slot, full in slot_names.items():
                                try:
                                    sk = winreg.OpenKey(k, slot)
                                    stack_sb.append((sk, full, depth + 1))
                                except OSError:
                                    pass
                        finally:
                            if k is not root_k:
                                winreg.CloseKey(k)
            except OSError:
                continue

        # 5. Dispositivos USB / Android ADB conectados historicamente (USBSTOR + Enum\USB)
        for usb_base, label in (
            (r"SYSTEM\CurrentControlSet\Enum\USBSTOR", "usbstor"),
            (r"SYSTEM\CurrentControlSet\Enum\USB", "usb_enum"),
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, usb_base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    i = 0
                    while True:
                        try:
                            dev_cls = winreg.EnumKey(k, i)
                            i += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(k, dev_cls) as dk:
                                j = 0
                                while True:
                                    try:
                                        inst = winreg.EnumKey(dk, j)
                                        j += 1
                                    except OSError:
                                        break
                                    checked += 1
                                    try:
                                        with winreg.OpenKey(dk, inst) as ik:
                                            ts = filetime_to_iso(winreg.QueryInfoKey(ik)[2])
                                            fn = ""
                                            dd = ""
                                            try:
                                                fn = str(winreg.QueryValueEx(ik, "FriendlyName")[0])
                                            except OSError:
                                                pass
                                            try:
                                                dd = str(winreg.QueryValueEx(ik, "DeviceDesc")[0])
                                            except OSError:
                                                pass
                                            text = f"{dev_cls} {fn} {dd}"
                                            low = text.lower()
                                            if label == "usb_enum" and any(t in low for t in ("adb interface", "android composite", "android bootloader", "android phone", "kmbox", "cronus", "xim matrix", "xim apex")):
                                                is_hw_cheat = any(t in low for t in ("kmbox", "cronus", "xim matrix", "xim apex"))
                                                findings.append(
                                                    Finding(
                                                        target="Hardware Aim / KMBox / Arduino Hid" if is_hw_cheat else "ADB (Android Debug Bridge)",
                                                        domain="cheat_injetor" if is_hw_cheat else DOMAIN_CONTEXTUAL,
                                                        collector=self.name,
                                                        category="usb_adb_device",
                                                        detail=f"Dispositivo USB registrado: {fn or dd or dev_cls} ({dev_cls}\\{inst})",
                                                        weight=10 if is_hw_cheat else 2,
                                                        confidence=CONF_HIGH if is_hw_cheat else CONF_INFO,
                                                        dedup_key=f"usb:{dev_cls.lower()}:{inst.lower()}",
                                                        timestamp_utc=ts,
                                                    )
                                                )
                                    except OSError:
                                        continue
                        except OSError:
                            continue
            except OSError:
                continue

        # 6. Exclusões do Windows Defender (cheat loaders frequentemente exigem exclusão!)
        excl_base = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
        excl_denied = False
        for sub in ("Paths", "Processes", "Extensions", "IpAddresses"):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, f"{excl_base}\\{sub}", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                ) as k:
                    ts = filetime_to_iso(winreg.QueryInfoKey(k)[2])
                    i = 0
                    while True:
                        try:
                            vname, _vd, _ = winreg.EnumValue(k, i)
                            i += 1
                        except OSError:
                            break
                        checked += 1
                        if ctx.is_self(path=vname):
                            continue
                        hits = ctx.signatures.match_path(vname) + ctx.signatures.match_text(vname)
                        hits = ctx.signatures.disambiguate_hits(hits, vname)
                        if hits:
                            for h in hits:
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="defender_exclusao_alvo",
                                        detail=f"Exclusão no Windows Defender ({sub}): {vname}",
                                        weight=12,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"defexcl:{h.rule.name}:{vname.lower()}",
                                        timestamp_utc=ts,
                                        path=vname if sub == "Paths" else None,
                                    )
                                )
                        else:
                            # Exclusões amplas (ex.: C:\, Downloads, Desktop, Temp, .exe, .dll) são alerta anti-forense/cheat!
                            low_v = vname.strip().lower().rstrip("\\")
                            broad = (
                                low_v in ("c:", "d:", "e:", "exe", ".exe", "dll", ".dll")
                                or low_v.endswith(("\\downloads", "\\desktop", "\\temp", "\\appdata\\local\\temp"))
                            )
                            findings.append(
                                Finding(
                                    target="Exclusões do Windows Defender",
                                    domain=DOMAIN_ANTIFORENSICS if broad else DOMAIN_CONTEXTUAL,
                                    collector=self.name,
                                    category="defender_exclusao_ampla" if broad else "defender_exclusao",
                                    detail=f"Exclusão Defender ({sub}): {vname}" + (" [EXCLUSÃO AMPLA/RISCO]" if broad else ""),
                                    weight=9 if broad else 2,
                                    confidence=CONF_HIGH if broad else CONF_INFO,
                                    dedup_key=f"defexcl_raw:{sub}:{low_v}",
                                    timestamp_utc=ts,
                                    path=vname if sub == "Paths" else None,
                                )
                            )
            except PermissionError:
                excl_denied = True
            except OSError as exc:
                if getattr(exc, "winerror", 0) == 5:
                    excl_denied = True
        if excl_denied and not ctx.is_admin:
            restricted.append("Exclusões do Windows Defender (requer Admin)")

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} MRUs, ShellBags, dispositivos USB e exclusões Defender analisados",
            restricted_items=restricted,
        )
