"""Coletor [6]: Artefatos forenses de execução no Registro (sobrevivem à desinstalação!).

Inspeciona:
  - BAM / DAM (Background/Desktop Activity Moderator) com timestamp UTC exato
  - UserAssist (ROT13 + KnownFolders + run_count + last_run FILETIME)
  - ShimCache / AppCompatCache (Windows 10/11 formato '10ts')
  - MuiCache
  - AppCompatFlags (Compatibility Assistant Store, Layers, Persisted)
  - InstalledSDB (shims customizados)
  - FeatureUsage (AppSwitched, AppLaunch, ShowJumpView)
  - GameConfigStore\\Children (Xbox Game Bar / DX / OpenGL — loga emuladores!)
  - Audio PolicyConfig\\PropertyStore (todo app que já reproduziu som!)
  - DirectInput (apps que leram mouse/teclado/gamepad em baixo nível)
"""

from __future__ import annotations

import os
import struct
import winreg

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CONF_MEDIUM,
    CollectorStatus,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..parsers.shimcache import parse_shimcache_win10
from ..parsers.userassist import parse_userassist_value
from ..utils import filetime_to_iso, normalize_device_path
from . import BaseCollector, ScanContext


class RegistryExecutionCollector(BaseCollector):
    name = "registry_execution"
    label = "Registro: histórico de execução (BAM, UserAssist, ShimCache, GameBar, Áudio)"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []

        def _record_path_hits(
            raw_path: str,
            category: str,
            extra_txt: str = "",
            ts_utc: str | None = None,
            base_weight: int = 8,
            base_conf: str = CONF_HIGH,
            dedup_prefix: str = "exec",
            extra: dict | None = None,
        ) -> None:
            norm = normalize_device_path(raw_path, ctx.device_map)
            if not norm or ctx.is_self(path=norm):
                return
            hits = ctx.signatures.match_path(norm)
            if not hits:
                return
            exists = os.path.exists(norm) if (len(norm) > 2 and norm[1] == ":") else None
            ex_note = ""
            if exists is True:
                ex_note = " [existe]"
            elif exists is False:
                ex_note = " [APAGADO]"
            for h in hits:
                is_gen = h.is_generic
                w = 2 if is_gen else (base_weight if h.rule.domain != "contextual" else 2)
                c = CONF_LOW if is_gen else (base_conf if h.rule.domain != "contextual" else CONF_INFO)
                detail = f"{norm}{ex_note}"
                if extra_txt:
                    detail += f" ({extra_txt})"
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category=category,
                        detail=detail,
                        weight=w,
                        confidence=c,
                        dedup_key=f"{dedup_prefix}:{h.rule.name}:{norm.lower()}",
                        timestamp_utc=ts_utc,
                        path=norm,
                        is_generic=is_gen,
                        extra=extra or {},
                    )
                )

        # 1. BAM / DAM (requer Admin no Win10/11)
        bam_ok = False
        for svc_name in ("bam", "dam"):
            for sub_base in (
                f"SYSTEM\\CurrentControlSet\\Services\\{svc_name}\\State\\UserSettings",
                f"SYSTEM\\CurrentControlSet\\Services\\{svc_name}\\UserSettings",
            ):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, sub_base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as k:
                        bam_ok = True
                        si = 0
                        while True:
                            try:
                                sid = winreg.EnumKey(k, si)
                                si += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(k, sid, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as sk:
                                    vi = 0
                                    while True:
                                        try:
                                            vname, vdata, vtype = winreg.EnumValue(sk, vi)
                                            vi += 1
                                        except OSError:
                                            break
                                        if vtype != winreg.REG_BINARY or not isinstance(vdata, (bytes, bytearray)) or len(vdata) < 8:
                                            continue
                                        if vname.lower() in ("version", "sequencenumber"):
                                            continue
                                        checked += 1
                                        ft = struct.unpack_from("<Q", vdata, 0)[0]
                                        ts = filetime_to_iso(ft)
                                        _record_path_hits(
                                            vname,
                                            category=f"{svc_name}_execucao",
                                            extra_txt=f"{svc_name.upper()} SID={sid}",
                                            ts_utc=ts,
                                            base_weight=11,
                                            base_conf=CONF_DEFINITIVE,
                                            dedup_prefix=svc_name,
                                        )
                            except OSError:
                                continue
                except OSError:
                    continue
        if not bam_ok and not ctx.is_admin:
            restricted.append("BAM/DAM (histórico exato de execução do kernel — requer Admin)")

        # 2. UserAssist (ROT13 + contagem + última execução)
        ua_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ua_base) as k:
                gi = 0
                while True:
                    try:
                        guid = winreg.EnumKey(k, gi)
                        gi += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(k, f"{guid}\\Count") as ck:
                            vi = 0
                            while True:
                                try:
                                    vname, vdata, _ = winreg.EnumValue(ck, vi)
                                    vi += 1
                                except OSError:
                                    break
                                checked += 1
                                ua = parse_userassist_value(vname, vdata if isinstance(vdata, (bytes, bytearray)) else b"")
                                if not ua:
                                    continue
                                expanded = os.path.expandvars(ua.resolved_path)
                                _record_path_hits(
                                    expanded,
                                    category="userassist",
                                    extra_txt=f"execuções={ua.run_count}, foco={ua.focus_time_ms // 1000}s",
                                    ts_utc=ua.last_run_utc,
                                    base_weight=10,
                                    base_conf=CONF_DEFINITIVE,
                                    dedup_prefix="ua",
                                    extra={"run_count": ua.run_count, "focus_ms": ua.focus_time_ms},
                                )
                    except OSError:
                        continue
        except OSError:
            pass

        # 3. ShimCache / AppCompatCache (Win10/11 '10ts')
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as k:
                blob, _ = winreg.QueryValueEx(k, "AppCompatCache")
                if isinstance(blob, (bytes, bytearray)):
                    for entry in parse_shimcache_win10(bytes(blob)):
                        checked += 1
                        _record_path_hits(
                            entry.path,
                            category="shimcache",
                            extra_txt=f"pos=#{entry.order_index}, mtime={entry.last_modified_utc or '-'}",
                            ts_utc=entry.last_modified_utc,
                            base_weight=9,
                            base_conf=CONF_HIGH,
                            dedup_prefix="shim",
                        )
        except OSError:
            if not ctx.is_admin:
                restricted.append("ShimCache / AppCompatCache")

        # 4. MuiCache, AppCompatFlags (Store / Layers / Persisted)
        simple_exec_keys = (
            (winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "muicache", 7),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "appcompat_store", 9),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "appcompat_persisted", 8),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", "appcompat_layers", 7),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", "appcompat_layers", 7),
        )
        for root, path, cat, weight in simple_exec_keys:
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    i = 0
                    while True:
                        try:
                            vname, vdata, _ = winreg.EnumValue(k, i)
                            i += 1
                        except OSError:
                            break
                        checked += 1
                        clean_name = vname
                        for suffix in (".FriendlyAppName", ".ApplicationCompany"):
                            if clean_name.endswith(suffix):
                                clean_name = clean_name[: -len(suffix)]
                        vtxt = vdata if isinstance(vdata, str) else ""
                        _record_path_hits(
                            clean_name,
                            category=cat,
                            extra_txt=vtxt[:120] if vtxt else "",
                            base_weight=weight,
                            base_conf=CONF_HIGH,
                            dedup_prefix=cat,
                        )
                        # MuiCache guarda o FriendlyAppName / CompanyName — pega renomeados antigos!
                        if cat == "muicache" and vtxt and not ctx.is_self(path=clean_name):
                            for h in ctx.signatures.match_text(vtxt):
                                if h.is_generic:
                                    continue
                                findings.append(
                                    Finding(
                                        target=h.rule.name,
                                        domain=h.rule.domain,
                                        collector=self.name,
                                        category="muicache_nome",
                                        detail=f"MuiCache '{vtxt}' -> {clean_name}",
                                        weight=7 if h.rule.domain != "contextual" else 2,
                                        confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                        dedup_key=f"mui_txt:{h.rule.name}:{clean_name.lower()}",
                                        path=clean_name,
                                    )
                                )
            except OSError:
                continue

        # 5. FeatureUsage (AppSwitched / AppLaunch / ShowJumpView)
        fu_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
        for sub in ("AppSwitched", "AppLaunch", "ShowJumpView"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{fu_base}\\{sub}") as k:
                    i = 0
                    while True:
                        try:
                            vname, vdata, _ = winreg.EnumValue(k, i)
                            i += 1
                        except OSError:
                            break
                        checked += 1
                        from ..parsers.userassist import resolve_known_folder
                        resolved = os.path.expandvars(resolve_known_folder(vname))
                        _record_path_hits(
                            resolved,
                            category=f"feature_{sub.lower()}",
                            extra_txt=f"contagem={vdata}" if isinstance(vdata, int) else "",
                            base_weight=8,
                            base_conf=CONF_HIGH,
                            dedup_prefix=f"fu_{sub.lower()}",
                        )
            except OSError:
                continue

        # 6. GameConfigStore\Children (Xbox Game Bar / DirectX / OpenGL — registra todo emulador aberto!)
        gcs_base = r"System\GameConfigStore\Children"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, gcs_base) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    checked += 1
                    try:
                        with winreg.OpenKey(k, sub) as sk:
                            _s, _v, kft = winreg.QueryInfoKey(sk)
                            ts = filetime_to_iso(kft)
                            exe_path = ""
                            title = ""
                            try:
                                exe_path = str(winreg.QueryValueEx(sk, "MatchedExeFullPath")[0])
                            except OSError:
                                pass
                            try:
                                title = str(winreg.QueryValueEx(sk, "TitleName")[0])
                            except OSError:
                                pass
                            try:
                                lft = winreg.QueryValueEx(sk, "LastUsedTime")[0]
                                if isinstance(lft, int) and lft > 0:
                                    ts = filetime_to_iso(lft) or ts
                            except OSError:
                                pass
                            if exe_path:
                                _record_path_hits(
                                    exe_path,
                                    category="gameconfigstore",
                                    extra_txt=f"GameBar título='{title}'" if title else "GameBar/DX",
                                    ts_utc=ts,
                                    base_weight=10,
                                    base_conf=CONF_DEFINITIVE,
                                    dedup_prefix="gcs",
                                )
                    except OSError:
                        continue
        except OSError:
            pass

        # 7. Audio PolicyConfig\PropertyStore (todo app que já emitiu áudio no Windows!)
        audio_base = r"Software\Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, audio_base) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    checked += 1
                    try:
                        with winreg.OpenKey(k, sub) as sk:
                            _s, _v, kft = winreg.QueryInfoKey(sk)
                            ts = filetime_to_iso(kft)
                            raw = str(winreg.QueryValueEx(sk, "")[0])
                    except OSError:
                        continue
                    # Formato típico: {2}.\\?\hdaudio#...|\\Device\\HarddiskVolume3\\...\\HD-Player.exe%b{...}
                    if "|" in raw:
                        part = raw.split("|", 1)[1].split("%b", 1)[0]
                    else:
                        part = raw
                    _record_path_hits(
                        part,
                        category="audio_session",
                        extra_txt="histórico de sessão de áudio",
                        ts_utc=ts,
                        base_weight=9,
                        base_conf=CONF_HIGH,
                        dedup_prefix="audio",
                    )
        except OSError:
            pass

        # 8. DirectInput (captura de mouse/teclado/gamepad de baixo nível)
        di_base = r"Software\Microsoft\DirectInput"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, di_base) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    checked += 1
                    # Ex.: HD-PLAYER.EXE5F3A123400123456
                    exe_part = sub.split(".EXE", 1)[0] + ".exe" if ".EXE" in sub.upper() else sub
                    hits = ctx.signatures.match_exe_name(exe_part)
                    for h in hits:
                        if h.is_generic:
                            continue
                        ts = None
                        try:
                            with winreg.OpenKey(k, sub) as sk:
                                ts = filetime_to_iso(winreg.QueryInfoKey(sk)[2])
                        except OSError:
                            pass
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="directinput",
                                detail=f"DirectInput registro de entrada: {sub}",
                                weight=8 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"di:{h.rule.name}:{exe_part.lower()}",
                                timestamp_utc=ts,
                            )
                        )
        except OSError:
            pass

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} registros de execução (BAM/UserAssist/ShimCache/GameBar/Áudio/DI) analisados",
            restricted_items=restricted,
        )
