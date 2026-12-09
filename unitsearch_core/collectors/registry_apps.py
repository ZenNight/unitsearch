"""Coletor [5]: Registro de apps (multi-usuário/WOW64), Uninstall, MSI, AppX, Classes, Run e Regedit Mouse FF."""

from __future__ import annotations

import os
import winreg
from typing import Any

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_BYPASS_FF,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..signatures.freefire import (
    DEFAULT_SMOOTH_MOUSE_X_CURVE,
    DEFAULT_SMOOTH_MOUSE_Y_CURVE,
    DEFAULT_WINDOWS_MOUSE_VALUES,
    FF_REGEDIT_KEY_TOKENS,
    NATIVE_MOUSE_REG_KEYS,
)
from ..utils import filetime_to_iso
from . import BaseCollector, ScanContext

VIEWS = (
    (winreg.KEY_WOW64_64KEY, "64"),
    (winreg.KEY_WOW64_32KEY, "32"),
)


def _iter_loaded_user_sids() -> list[str]:
    """Lista SIDs carregados em HKEY_USERS (exclui .DEFAULT e sufixos _Classes)."""
    sids: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                    i += 1
                except OSError:
                    break
                if sub.startswith("S-1-5-21-") and not sub.endswith("_Classes"):
                    sids.append(sub)
    except OSError:
        pass
    return sids


def _key_last_write_iso(key_handle: Any) -> str | None:
    try:
        _sub, _vals, ft = winreg.QueryInfoKey(key_handle)
        return filetime_to_iso(ft)
    except OSError:
        return None


def analyze_mouse_regedit_dict(
    mouse_values: dict[str, Any],
    touch_values: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compara HKCU\\Control Panel\\Mouse e TouchPrediction contra padrões limpos do Windows 10/11.

    Separada como função pura para facilitar auditoria e testes unitários.
    """
    modified_standard: list[dict[str, str]] = []
    non_native_keys: list[dict[str, str]] = []
    suspicious_ff_keys: list[dict[str, str]] = []
    curve_modified: dict[str, bool] = {"SmoothMouseXCurve": False, "SmoothMouseYCurve": False}

    for k, v in mouse_values.items():
        kl = k.lower()
        if k == "SmoothMouseXCurve" and isinstance(v, (bytes, bytearray)):
            if bytes(v) != DEFAULT_SMOOTH_MOUSE_X_CURVE:
                curve_modified["SmoothMouseXCurve"] = True
                modified_standard.append({
                    "name": k,
                    "default": DEFAULT_SMOOTH_MOUSE_X_CURVE.hex()[:32] + "...",
                    "current": bytes(v).hex()[:32] + "...",
                    "note": "Curva de aceleração X customizada (MarkC fix ou pack Regedit FF)",
                })
        elif k == "SmoothMouseYCurve" and isinstance(v, (bytes, bytearray)):
            if bytes(v) != DEFAULT_SMOOTH_MOUSE_Y_CURVE:
                curve_modified["SmoothMouseYCurve"] = True
                modified_standard.append({
                    "name": k,
                    "default": DEFAULT_SMOOTH_MOUSE_Y_CURVE.hex()[:32] + "...",
                    "current": bytes(v).hex()[:32] + "...",
                    "note": "Curva de aceleração Y customizada (frequente em Regedit FF para puxar capa)",
                })
        elif k in DEFAULT_WINDOWS_MOUSE_VALUES:
            default_v = DEFAULT_WINDOWS_MOUSE_VALUES[k]
            cur_s = str(v).strip()
            if cur_s != default_v:
                # MouseSpeed=0 com MouseThreshold1/2=0 é apenas "desligar Aprimorar precisão do ponteiro" (legítimo!)
                note = ""
                if k == "MouseSpeed" and cur_s == "0":
                    note = "Desativar aceleração do Windows (comum/legítimo em FPS)"
                elif k in ("MouseThreshold1", "MouseThreshold2") and cur_s == "0":
                    note = "Aceleração do ponteiro desativada (comum/legítimo)"
                elif k == "MouseSensitivity":
                    try:
                        iv = int(cur_s)
                        if iv < 1 or iv > 20:
                            note = "VALOR FORA DA FAIXA DA UI DO WINDOWS (1..20) — alterado via .reg!"
                        else:
                            note = "Sensibilidade do Windows alterada (normal 1..20)"
                    except ValueError:
                        note = "Valor não numérico alterado via .reg"
                elif k in ("MouseHoverTime", "DoubleClickSpeed"):
                    try:
                        iv = int(cur_s)
                        if (k == "MouseHoverTime" and iv <= 20) or (k == "DoubleClickSpeed" and iv < 100):
                            note = "Valor extremo (comum em packs regedit)"
                    except ValueError:
                        pass
                modified_standard.append({
                    "name": k,
                    "default": default_v,
                    "current": cur_s,
                    "note": note,
                })
        elif kl not in NATIVE_MOUSE_REG_KEYS:
            item = {"name": k, "value": str(v)[:120]}
            non_native_keys.append(item)
            if any(tok in kl for tok in FF_REGEDIT_KEY_TOKENS) or kl in ("x", "y", "f", "s"):
                suspicious_ff_keys.append(item)

    touch_mods: list[dict[str, str]] = []
    for k, v in (touch_values or {}).items():
        kl = k.lower()
        if kl in ("latency", "sampletime"):
            try:
                iv = int(v)
                if iv not in (8,):  # Padrão Windows: Latency=8, SampleTime=8
                    touch_mods.append({"name": k, "default": "8", "current": str(v)})
            except (TypeError, ValueError):
                touch_mods.append({"name": k, "default": "8", "current": str(v)})
        elif any(tok in kl for tok in FF_REGEDIT_KEY_TOKENS):
            suspicious_ff_keys.append({"name": f"TouchPrediction\\{k}", "value": str(v)[:120]})

    # Classificação honesta: desligar MouseSpeed=0 NÃO é suspeito!
    out_of_range_sens = any("FORA DA FAIXA" in m.get("note", "") for m in modified_standard)
    return {
        "modified_standard": modified_standard,
        "non_native_keys": non_native_keys,
        "suspicious_ff_keys": suspicious_ff_keys,
        "curve_modified": curve_modified,
        "touch_prediction_modified": touch_mods,
        "has_out_of_range_sensitivity": out_of_range_sens,
        "is_suspicious": bool(suspicious_ff_keys or len(non_native_keys) >= 2 or out_of_range_sens),
    }


class RegistryAppsCollector(BaseCollector):
    name = "registry_apps"
    label = "Registro: chaves de apps, Uninstall, MSI, AppX, Classes e Regedit Mouse"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []

        user_roots: list[tuple[Any, str, str]] = [(winreg.HKEY_CURRENT_USER, "HKCU", "")]
        for sid in _iter_loaded_user_sids():
            user_roots.append((winreg.HKEY_USERS, f"HKU\\{sid}", sid + "\\"))

        # 1. Chaves conhecidas nas assinaturas (HKLM + HKCU/HKU, WOW64 64/32)
        for cr in ctx.signatures.rules:
            for reg_path in cr.rule.registry_keys:
                checked += 1
                # HKLM
                for view, vlbl in VIEWS:
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ | view) as k:
                            ts = _key_last_write_iso(k)
                            # Captura InstallDir / DataDir se existir para emulator_internals
                            for val_key in ("InstallDir", "DataDir", "EngineDir", "UserDefinedDir", "InstallPath"):
                                try:
                                    dval = str(winreg.QueryValueEx(k, val_key)[0])
                                    if cr.domain == "emulador" and dval and os.path.isdir(dval):
                                        ctx.remember_emulator_dir(cr.name, dval)
                                except OSError:
                                    pass
                            findings.append(
                                Finding(
                                    target=cr.name,
                                    domain=cr.domain,
                                    collector=self.name,
                                    category="registro_chave",
                                    detail=f"HKLM\\{reg_path} (WOW{vlbl})",
                                    weight=9 if cr.domain != "contextual" else 3,
                                    confidence=CONF_DEFINITIVE if cr.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"regkey:{cr.name}:hklm:{reg_path.lower()}",
                                    timestamp_utc=ts,
                                )
                            )
                            break
                    except OSError:
                        continue
                # HKCU
                for view, vlbl in VIEWS:
                    try:
                        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_READ | view) as k:
                            ts = _key_last_write_iso(k)
                            for val_key in ("InstallDir", "DataDir", "InstallPath"):
                                try:
                                    dval = str(winreg.QueryValueEx(k, val_key)[0])
                                    if cr.domain == "emulador" and dval and os.path.isdir(dval):
                                        ctx.remember_emulator_dir(cr.name, dval)
                                except OSError:
                                    pass
                            findings.append(
                                Finding(
                                    target=cr.name,
                                    domain=cr.domain,
                                    collector=self.name,
                                    category="registro_chave",
                                    detail=f"HKCU\\{reg_path} (WOW{vlbl})",
                                    weight=8 if cr.domain != "contextual" else 3,
                                    confidence=CONF_HIGH if cr.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"regkey:{cr.name}:hkcu:{reg_path.lower()}",
                                    timestamp_utc=ts,
                                )
                            )
                            break
                    except OSError:
                        continue

        # 2. Uninstall (HKLM + HKCU, 64/32)
        uninst_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        for root, rname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            for view, vlbl in VIEWS:
                try:
                    with winreg.OpenKey(root, uninst_base, 0, winreg.KEY_READ | view) as k:
                        i = 0
                        while True:
                            try:
                                sub = winreg.EnumKey(k, i)
                                i += 1
                            except OSError:
                                break
                            checked += 1
                            try:
                                with winreg.OpenKey(k, sub, 0, winreg.KEY_READ | view) as sk:
                                    ts = _key_last_write_iso(sk)
                                    vals = {}
                                    for fn in ("DisplayName", "Publisher", "InstallLocation", "UninstallString", "InstallDate", "DisplayVersion"):
                                        try:
                                            vals[fn] = str(winreg.QueryValueEx(sk, fn)[0])
                                        except OSError:
                                            pass
                            except OSError:
                                continue
                            dname = vals.get("DisplayName") or sub
                            pub = vals.get("Publisher", "")
                            iloc = vals.get("InstallLocation", "")
                            ustr = vals.get("UninstallString", "")
                            if ctx.is_self(path=iloc or ustr):
                                continue
                            hits = []
                            hits.extend(ctx.signatures.match_text(dname))
                            if iloc:
                                hits.extend(ctx.signatures.match_path(iloc))
                            if ustr:
                                hits.extend(ctx.signatures.match_path(ustr))
                            hits = ctx.signatures.disambiguate_hits(hits, f"{dname} {pub} {iloc} {ustr}")
                            for h in hits:
                                if h.is_generic:
                                    continue
                                if iloc and h.rule.domain == "emulador" and os.path.isdir(iloc):
                                    ctx.remember_emulator_dir(h.rule.name, iloc)
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="programa_instalado",
                                        detail=f"{rname}(WOW{vlbl}): {dname} v{vals.get('DisplayVersion', '?')} | pub={pub or '-'} | dir={iloc or '-'} | InstallDate={vals.get('InstallDate', '-')}",
                                        weight=10 if h.rule.domain != "contextual" else 3,
                                        confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                        dedup_key=f"uninst:{h.rule.name}:{dname.lower()}",
                                        timestamp_utc=ts,
                                        path=iloc or None,
                                    )
                                )
                except OSError:
                    continue

        # 3. Windows Installer Products (sobrevive parcialmente em metadados MSI)
        msi_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, msi_base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                si = 0
                while True:
                    try:
                        sid = winreg.EnumKey(k, si)
                        si += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(k, f"{sid}\\Products", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as pk:
                            pi = 0
                            while True:
                                try:
                                    prod = winreg.EnumKey(pk, pi)
                                    pi += 1
                                except OSError:
                                    break
                                checked += 1
                                try:
                                    with winreg.OpenKey(pk, f"{prod}\\InstallProperties") as ipk:
                                        dn = str(winreg.QueryValueEx(ipk, "DisplayName")[0])
                                        ts = _key_last_write_iso(ipk)
                                except OSError:
                                    continue
                                for h in ctx.signatures.match_text(dn):
                                    if h.is_generic:
                                        continue
                                    findings.append(
                                        Finding(
                                            target=h.rule.name,
                                            domain=h.rule.domain,
                                            collector=self.name,
                                            category="msi_product",
                                            detail=f"MSI Product ({sid}): {dn}",
                                            weight=7 if h.rule.domain != "contextual" else 2,
                                            confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                            dedup_key=f"msi:{h.rule.name}:{dn.lower()}",
                                            timestamp_utc=ts,
                                        )
                                    )
                    except OSError:
                        continue
        except OSError:
            if not ctx.is_admin:
                restricted.append("Windows Installer UserData")

        # 4. App Paths & Run / RunOnce (persistência/inicialização)
        run_keys = (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )
        for root, rname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            for view, _vlbl in VIEWS:
                # App Paths
                try:
                    with winreg.OpenKey(root, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", 0, winreg.KEY_READ | view) as k:
                        i = 0
                        while True:
                            try:
                                sub = winreg.EnumKey(k, i)
                                i += 1
                            except OSError:
                                break
                            checked += 1
                            val = ""
                            try:
                                with winreg.OpenKey(k, sub) as sk:
                                    val = str(winreg.QueryValueEx(sk, "")[0])
                            except OSError:
                                pass
                            hits = ctx.signatures.match_exe_name(sub, context=val) + (ctx.signatures.match_path(val) if val else [])
                            for h in ctx.signatures.disambiguate_hits(hits, f"{sub} {val}"):
                                if h.is_generic:
                                    continue
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="app_paths",
                                        detail=f"{rname}\\App Paths\\{sub} -> {val}",
                                        weight=6,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"apppath:{h.rule.name}:{sub.lower()}",
                                        path=val or None,
                                    )
                                )
                except OSError:
                    pass
                # Run / RunOnce
                for rk in run_keys:
                    try:
                        with winreg.OpenKey(root, rk, 0, winreg.KEY_READ | view) as k:
                            i = 0
                            while True:
                                try:
                                    vn, vd, _ = winreg.EnumValue(k, i)
                                    i += 1
                                except OSError:
                                    break
                                checked += 1
                                vstr = vd if isinstance(vd, str) else ""
                                hits = ctx.signatures.match_text(f"{vn} {vstr}")
                                for h in hits:
                                    if h.is_generic:
                                        continue
                                    findings.append(
                                        Finding(
                                            target=h.rule.name,
                                            domain=h.rule.domain,
                                            collector=self.name,
                                            category="autorun",
                                            detail=f"{rname}\\{rk}\\{vn} -> {vstr or '[StartupApproved]'}",
                                            weight=7 if h.rule.domain != "contextual" else 2,
                                            confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                            dedup_key=f"run:{h.rule.name}:{vn.lower()}",
                                            path=vstr or None,
                                        )
                                    )
                    except OSError:
                        pass

        # 5. Associações de arquivo suspeitas (.apk, .xapk, .apkm, .vdi, .vmdk, .bstack, .ldbk, .ct)
        for ext in (".apk", ".xapk", ".apkm", ".vdi", ".vmdk", ".bstack", ".ldbk", ".ct", ".ahk"):
            checked += 1
            for root, rname in ((winreg.HKEY_CLASSES_ROOT, "HKCR"), (winreg.HKEY_CURRENT_USER, "HKCU\\Software\\Classes")):
                sub = ext if root == winreg.HKEY_CLASSES_ROOT else f"Software\\Classes\\{ext}"
                try:
                    with winreg.OpenKey(root, sub) as k:
                        progid = str(winreg.QueryValueEx(k, "")[0])
                        if not progid:
                            continue
                        for h in ctx.signatures.match_text(progid):
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="associacao_arquivo",
                                    detail=f"Extensão '{ext}' associada a '{progid}' ({rname})",
                                    weight=6,
                                    confidence=CONF_HIGH,
                                    dedup_key=f"assoc:{h.rule.name}:{ext}",
                                )
                            )
                except OSError:
                    pass

        # 6. Pacotes AppX / MSIX no Registro (ex.: Windows Subsystem for Android)
        appx_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, appx_path) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    checked += 1
                    for h in ctx.signatures.match_text(sub):
                        if h.is_generic:
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="appx_package",
                                detail=f"Pacote MSIX/AppX instalado: {sub}",
                                weight=9 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"appx:{h.rule.name}:{sub.lower()}",
                            )
                        )
        except OSError:
            pass

        # 7. Perfil Free Fire: auditoria de HKCU\Control Panel\Mouse e TouchPrediction (diff contra padrão)
        mouse_vals: dict[str, Any] = {}
        mouse_ts = None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse") as k:
                mouse_ts = _key_last_write_iso(k)
                i = 0
                while True:
                    try:
                        vn, vd, _ = winreg.EnumValue(k, i)
                        i += 1
                        mouse_vals[vn] = vd
                    except OSError:
                        break
        except OSError:
            pass

        touch_vals: dict[str, Any] = {}
        for tp_root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(tp_root, r"SOFTWARE\Microsoft\TouchPrediction") as k:
                    i = 0
                    while True:
                        try:
                            vn, vd, _ = winreg.EnumValue(k, i)
                            i += 1
                            touch_vals[vn] = vd
                        except OSError:
                            break
            except OSError:
                pass

        diff = analyze_mouse_regedit_dict(mouse_vals, touch_vals)
        diff["last_write_utc"] = mouse_ts
        ctx.mouse_regedit_diff = diff

        if ctx.config.profile == "freefire":
            if diff["suspicious_ff_keys"]:
                names_list = ", ".join(x["name"] for x in diff["suspicious_ff_keys"][:10])
                findings.append(
                    Finding(
                        target="Regedit Free Fire (Registro de Mouse/Touch)",
                        domain=DOMAIN_BYPASS_FF,
                        collector=self.name,
                        category="regedit_mouse_injetado",
                        detail=f"Chaves não-nativas típicas de Regedit FF em Control Panel\\Mouse / TouchPrediction: {names_list}",
                        weight=12,
                        confidence=CONF_HIGH,
                        dedup_key="mouse_regedit:ff_keys",
                        timestamp_utc=mouse_ts,
                        extra={"keys": diff["suspicious_ff_keys"][:20]},
                    )
                )
            elif len(diff["non_native_keys"]) >= 2:
                names_list = ", ".join(x["name"] for x in diff["non_native_keys"][:10])
                findings.append(
                    Finding(
                        target="Regedit Free Fire (Registro de Mouse/Touch)",
                        domain=DOMAIN_BYPASS_FF,
                        collector=self.name,
                        category="regedit_mouse_chaves_extras",
                        detail=f"Múltiplas chaves não-nativas em HKCU\\Control Panel\\Mouse: {names_list}",
                        weight=7,
                        confidence=CONF_MEDIUM,
                        dedup_key="mouse_regedit:non_native",
                        timestamp_utc=mouse_ts,
                    )
                )
            if diff["has_out_of_range_sensitivity"]:
                findings.append(
                    Finding(
                        target="Regedit Free Fire (Registro de Mouse/Touch)",
                        domain=DOMAIN_BYPASS_FF,
                        collector=self.name,
                        category="regedit_mouse_sensi_extrema",
                        detail=f"MouseSensitivity={mouse_vals.get('MouseSensitivity')} (fora da faixa padrão 1..20 do Windows — alterado via .reg)",
                        weight=9,
                        confidence=CONF_HIGH,
                        dedup_key="mouse_regedit:sens_oor",
                        timestamp_utc=mouse_ts,
                    )
                )
            if diff["curve_modified"]["SmoothMouseXCurve"] or diff["curve_modified"]["SmoothMouseYCurve"]:
                which = [k for k, v in diff["curve_modified"].items() if v]
                findings.append(
                    Finding(
                        target="Regedit Free Fire (Curva de Mouse Customizada)",
                        domain="contextual",
                        collector=self.name,
                        category="regedit_mouse_curva",
                        detail=f"Curva(s) modificada(s) em HKCU\\Control Panel\\Mouse: {', '.join(which)} (pode ser MarkC Mouse Fix ou pack Regedit FF)",
                        weight=4,
                        confidence=CONF_INFO,
                        dedup_key="mouse_regedit:curves",
                        timestamp_utc=mouse_ts,
                    )
                )

        # Outros SIDs (apenas se Admin e houver outro usuário carregado)
        if len(user_roots) > 1 and not ctx.is_admin:
            restricted.append("Hives HKU de outros usuários")

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} chaves/apps/associações/autoruns e Regedit Mouse inspecionados",
            restricted_items=restricted,
        )
