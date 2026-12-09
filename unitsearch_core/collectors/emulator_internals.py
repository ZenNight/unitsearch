"""Coletor [13]: Configs internas, logs, macros gravadas de emuladores e dual-boot BCD."""

from __future__ import annotations

import glob
import json
import os
import re
from typing import Any

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_BYPASS_FF,
    DOMAIN_EMULATOR,
    DOMAIN_MACRO,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..signatures.freefire import BATTLE_ROYALE_PACKAGES, COMMON_EMULATOR_SPOOF_MODELS
from ..utils import run_subprocess_safe, unix_to_iso
from . import BaseCollector, ScanContext


def parse_bluestacks_conf(text: str) -> dict[str, Any]:
    """Faz parse de bluestacks.conf (BlueStacks 4/5/MSI App Player) — função pura testável."""
    info: dict[str, Any] = {
        "instances": set(),
        "root_enabled": False,
        "adb_enabled": False,
        "adb_ports": [],
        "device_profiles": [],
        "spoofed_models": [],
        "detected_games": [],
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().lower()
        v = v.strip().strip('"')
        m_inst = re.match(r"bst\.instance\.([^.]+)\.", k)
        if m_inst:
            info["instances"].add(m_inst.group(1))
        if ("enable_root_access" in k or "rooting" in k) and v in ("1", "true"):
            info["root_enabled"] = True
        if "enable_adb_access" in k and v in ("1", "true"):
            info["adb_enabled"] = True
        if k.endswith(".adb_port") and v.isdigit():
            info["adb_ports"].append(int(v))
        if k.endswith(".device_profile_code") or k.endswith(".device_custom_model") or k.endswith(".device_profile"):
            if v:
                info["device_profiles"].append(v)
                if any(sm in v.lower() for sm in COMMON_EMULATOR_SPOOF_MODELS):
                    info["spoofed_models"].append(v)
        v_low = v.lower()
        for pkg, gname in BATTLE_ROYALE_PACKAGES.items():
            if pkg in v_low or pkg in k:
                lbl = f"{gname} ({pkg})"
                if lbl not in info["detected_games"]:
                    info["detected_games"].append(lbl)
    info["instances"] = sorted(info["instances"])
    info["adb_ports"] = sorted(set(info["adb_ports"]))
    info["device_profiles"] = sorted(set(info["device_profiles"]))
    info["spoofed_models"] = sorted(set(info["spoofed_models"]))
    return info


def parse_ldplayer_config(text: str) -> dict[str, Any]:
    """Faz parse de leidian*.config (JSON) do LDPlayer — função pura testável."""
    info: dict[str, Any] = {
        "phone_model": "",
        "phone_manufacturer": "",
        "root_enabled": False,
        "adb_debug": False,
        "spoofed_model": False,
    }
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return info
    if not isinstance(data, dict):
        return info
    model = str(data.get("propertySettings.phoneModel") or "")
    manuf = str(data.get("propertySettings.phoneManufacturer") or "")
    info["phone_model"] = model
    info["phone_manufacturer"] = manuf
    info["root_enabled"] = bool(data.get("basicSettings.rootMode"))
    adb_v = data.get("basicSettings.adbDebug")
    info["adb_debug"] = bool(adb_v and str(adb_v) not in ("0", "false", "False"))
    if any(sm in model.lower() for sm in COMMON_EMULATOR_SPOOF_MODELS):
        info["spoofed_model"] = True
    return info


def parse_smartgaga_ini(text: str) -> dict[str, Any]:
    """Faz parse de ProjectTitan.ini / Config do SmartGaGa — função pura testável."""
    info: dict[str, Any] = {"render_mode": "", "root": False, "games": [], "resolution": ""}
    for line in text.splitlines():
        line = line.strip()
        if "=" not in line or line.startswith((";", "#")):
            continue
        k, v = line.split("=", 1)
        kl = k.strip().lower()
        vl = v.strip().lower()
        if kl in ("rendermode", "render"):
            info["render_mode"] = v.strip()
        elif kl == "root" and vl in ("1", "true"):
            info["root"] = True
        elif kl in ("width", "height"):
            info["resolution"] += f"{kl}={v.strip()} "
        for pkg, gname in BATTLE_ROYALE_PACKAGES.items():
            if pkg in vl:
                lbl = f"{gname} ({pkg})"
                if lbl not in info["games"]:
                    info["games"].append(lbl)
    info["resolution"] = info["resolution"].strip()
    return info


class EmulatorInternalsCollector(BaseCollector):
    name = "emulator_internals"
    label = "Configs internas, logs, macros de emuladores e dual-boot BCD"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []
        internals: dict[str, Any] = {
            "bluestacks_msi": [],
            "ldplayer": [],
            "smartgaga": [],
            "macros_found": [],
            "game_keymaps": [],
        }

        progdata = os.environ.get("ProgramData", r"C:\ProgramData")
        localapp = os.environ.get("LOCALAPPDATA", "")

        # 1. BlueStacks / MSI App Player (bluestacks.conf + Macros + InputMapper + Logs)
        bs_candidates: list[tuple[str, str]] = [
            ("BlueStacks", os.path.join(progdata, "BlueStacks_nxt")),
            ("BlueStacks", os.path.join(progdata, "BlueStacks")),
            ("BlueStacks", os.path.join(progdata, "BlueStacks_bgp64")),
            ("MSI App Player", os.path.join(progdata, "BlueStacks_msi5")),
            ("MSI App Player", os.path.join(progdata, "BlueStacks_msi2")),
            ("MSI App Player", os.path.join(progdata, "BlueStacks_msi")),
        ]
        for emu_name in ("BlueStacks", "MSI App Player"):
            for d in ctx.discovered_emulator_dirs.get(emu_name, ()):
                bs_candidates.append((emu_name, d))

        seen_bs: set[str] = set()
        for emu_name, bdir in bs_candidates:
            if not bdir or not os.path.isdir(bdir):
                continue
            norm = os.path.normpath(bdir).lower()
            if norm in seen_bs:
                continue
            seen_bs.add(norm)
            if "msi" in norm:
                emu_name = "MSI App Player"

            conf_p = os.path.join(bdir, "bluestacks.conf")
            if os.path.isfile(conf_p):
                checked += 1
                try:
                    with open(conf_p, "r", encoding="utf-8", errors="replace") as f:
                        parsed = parse_bluestacks_conf(f.read(2 * 1024 * 1024))
                    ts = unix_to_iso(os.path.getmtime(conf_p))
                    parsed["emulator"] = emu_name
                    parsed["path"] = conf_p
                    parsed["mtime_utc"] = ts
                    internals["bluestacks_msi"].append(parsed)

                    summary_bits = [
                        f"instâncias={len(parsed['instances'])}",
                        f"root={parsed['root_enabled']}",
                        f"adb={parsed['adb_enabled']}",
                    ]
                    if parsed["device_profiles"]:
                        summary_bits.append(f"perfis={','.join(parsed['device_profiles'][:3])}")
                    findings.append(
                        Finding(
                            target=emu_name,
                            domain=DOMAIN_EMULATOR,
                            collector=self.name,
                            category="emulador_config_interna",
                            detail=f"{conf_p} ({'; '.join(summary_bits)})",
                            weight=12,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"bsconf:{emu_name}:{conf_p.lower()}",
                            timestamp_utc=ts,
                            path=conf_p,
                            extra=parsed,
                        )
                    )
                    if parsed["root_enabled"]:
                        findings.append(
                            Finding(
                                target=f"{emu_name} (Root Habilitado)",
                                domain=DOMAIN_BYPASS_FF,
                                collector=self.name,
                                category="emulador_root_ativo",
                                detail=f"Root habilitado em {conf_p} (enable_root_access=1)",
                                weight=9,
                                confidence=CONF_HIGH,
                                dedup_key=f"bsroot:{conf_p.lower()}",
                                timestamp_utc=ts,
                                path=conf_p,
                            )
                        )
                    if parsed["spoofed_models"]:
                        findings.append(
                            Finding(
                                target="Spoof de Modelo em Emulador",
                                domain=DOMAIN_BYPASS_FF,
                                collector=self.name,
                                category="emulador_spoof_perfil",
                                detail=f"{emu_name} configurado com perfil popular de spoof: {', '.join(parsed['spoofed_models'])}",
                                weight=6,
                                confidence=CONF_MEDIUM,
                                dedup_key=f"bsspoof:{conf_p.lower()}",
                                timestamp_utc=ts,
                                path=conf_p,
                            )
                        )
                except OSError:
                    pass

            # Macros gravadas no BlueStacks/MSI (UserScripts/*.json ou Macros/*.json)
            macro_globs = (
                os.path.join(bdir, "Engine", "UserData", "InputMapper", "UserScripts", "*.json"),
                os.path.join(bdir, "Engine", "UserData", "InputMapper", "Macros", "*.json"),
                os.path.join(bdir, "UserData", "InputMapper", "UserScripts", "*.json"),
            )
            for mg in macro_globs:
                for mf in glob.glob(mg):
                    checked += 1
                    try:
                        ts = unix_to_iso(os.path.getmtime(mf))
                    except OSError:
                        ts = None
                    mname = os.path.basename(mf)
                    internals["macros_found"].append({"emulator": emu_name, "file": mf, "mtime_utc": ts})
                    findings.append(
                        Finding(
                            target=f"Macro Interna de Emulador ({emu_name})",
                            domain=DOMAIN_MACRO,
                            collector=self.name,
                            category="macro_emulador",
                            detail=f"Script de macro gravado no {emu_name}: {mname} ({mf})",
                            weight=10,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"bsmacro:{mf.lower()}",
                            timestamp_utc=ts,
                            path=mf,
                        )
                    )

            # Keymaps de jogos Battle Royale (InputMapper\UserFiles\com.dts.freefire*.cfg)
            km_globs = (
                os.path.join(bdir, "Engine", "UserData", "InputMapper", "UserFiles", "*.cfg"),
                os.path.join(bdir, "Engine", "UserData", "InputMapper", "GameControls", "*.cfg"),
            )
            for kg in km_globs:
                for kf in glob.glob(kg):
                    checked += 1
                    bn = os.path.basename(kf).lower()
                    for pkg, gname in BATTLE_ROYALE_PACKAGES.items():
                        if pkg in bn:
                            ts = unix_to_iso(os.path.getmtime(kf))
                            internals["game_keymaps"].append({"emulator": emu_name, "game": gname, "file": kf, "mtime_utc": ts})
                            findings.append(
                                Finding(
                                    target=emu_name,
                                    domain=DOMAIN_EMULATOR,
                                    collector=self.name,
                                    category="keymap_jogo_emulador",
                                    detail=f"Keymap personalizado de '{gname}' ({pkg}) encontrado em {emu_name}: {kf}",
                                    weight=10,
                                    confidence=CONF_DEFINITIVE,
                                    dedup_key=f"bskm:{emu_name}:{pkg}",
                                    timestamp_utc=ts,
                                    path=kf,
                                )
                            )

            # Logs internos (Logs\Player*.log) — busca sessões de Free Fire / Battle Royale
            for lf in sorted(glob.glob(os.path.join(bdir, "Logs", "*.log")), key=os.path.getmtime, reverse=True)[:4]:
                checked += 1
                try:
                    with open(lf, "r", encoding="utf-8", errors="ignore") as f:
                        tail = f.read(512 * 1024).lower()
                    ts = unix_to_iso(os.path.getmtime(lf))
                    for pkg, gname in BATTLE_ROYALE_PACKAGES.items():
                        if pkg in tail:
                            findings.append(
                                Finding(
                                    target=emu_name,
                                    domain=DOMAIN_EMULATOR,
                                    collector=self.name,
                                    category="log_interno_jogo",
                                    detail=f"Log interno {os.path.basename(lf)} referencia '{gname}' ({pkg})",
                                    weight=9,
                                    confidence=CONF_DEFINITIVE,
                                    dedup_key=f"bslog:{emu_name}:{pkg}",
                                    timestamp_utc=ts,
                                    path=lf,
                                )
                            )
                except OSError:
                    pass

        # 2. LDPlayer (vms\config\leidian*.config + operationRecords\*.record + customizeConfigs)
        ld_dirs = set(ctx.discovered_emulator_dirs.get("LDPlayer", set()))
        for drv in ctx.drives:
            for rel in ("LDPlayer", "LDPlayer9", "LDPlayer4", "LDPlayer3", "XuanZhi\\LDPlayer", "ChangZhi\\dnplayer2"):
                p = os.path.join(drv["root"], rel)
                if os.path.isdir(p):
                    ld_dirs.add(p)
        for ldir in sorted(ld_dirs):
            for cf in glob.glob(os.path.join(ldir, "**", "leidian*.config"), recursive=True)[:10]:
                checked += 1
                try:
                    with open(cf, "r", encoding="utf-8", errors="replace") as f:
                        parsed = parse_ldplayer_config(f.read(256 * 1024))
                    ts = unix_to_iso(os.path.getmtime(cf))
                    parsed["path"] = cf
                    internals["ldplayer"].append(parsed)
                    findings.append(
                        Finding(
                            target="LDPlayer",
                            domain=DOMAIN_EMULATOR,
                            collector=self.name,
                            category="emulador_config_interna",
                            detail=f"Config LDPlayer {cf} (modelo='{parsed['phone_manufacturer']} {parsed['phone_model']}', root={parsed['root_enabled']}, adb={parsed['adb_debug']})",
                            weight=12,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"ldconf:{cf.lower()}",
                            timestamp_utc=ts,
                            path=cf,
                        )
                    )
                except OSError:
                    pass
            for rec in glob.glob(os.path.join(ldir, "**", "operationRecords", "*.record"), recursive=True)[:30]:
                checked += 1
                ts = unix_to_iso(os.path.getmtime(rec))
                internals["macros_found"].append({"emulator": "LDPlayer", "file": rec, "mtime_utc": ts})
                findings.append(
                    Finding(
                        target="Macro Interna de Emulador (LDPlayer)",
                        domain=DOMAIN_MACRO,
                        collector=self.name,
                        category="macro_emulador",
                        detail=f"Macro gravada (operationRecord) no LDPlayer: {rec}",
                        weight=10,
                        confidence=CONF_DEFINITIVE,
                        dedup_key=f"ldmacro:{rec.lower()}",
                        timestamp_utc=ts,
                        path=rec,
                    )
                )
            for km in glob.glob(os.path.join(ldir, "**", "customizeConfigs", "*.cfg"), recursive=True)[:30]:
                checked += 1
                bn = os.path.basename(km).lower()
                for pkg, gname in BATTLE_ROYALE_PACKAGES.items():
                    if pkg in bn:
                        ts = unix_to_iso(os.path.getmtime(km))
                        internals["game_keymaps"].append({"emulator": "LDPlayer", "game": gname, "file": km, "mtime_utc": ts})
                        findings.append(
                            Finding(
                                target="LDPlayer",
                                domain=DOMAIN_EMULATOR,
                                collector=self.name,
                                category="keymap_jogo_emulador",
                                detail=f"Keymap personalizado de '{gname}' no LDPlayer: {km}",
                                weight=10,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"ldkm:{pkg}",
                                timestamp_utc=ts,
                                path=km,
                            )
                        )

        # 3. SmartGaGa / ProjectTitan (ProjectTitan.ini + KeyMap)
        sg_dirs = set(ctx.discovered_emulator_dirs.get("SmartGaGa (ProjectTitan)", set()))
        if localapp:
            p_sg = os.path.join(localapp, "SmartGaGa")
            if os.path.isdir(p_sg):
                sg_dirs.add(p_sg)
        for sdir in sorted(sg_dirs):
            for ini in glob.glob(os.path.join(sdir, "**", "ProjectTitan.ini"), recursive=True)[:5]:
                checked += 1
                try:
                    with open(ini, "r", encoding="utf-8", errors="replace") as f:
                        parsed = parse_smartgaga_ini(f.read(256 * 1024))
                    ts = unix_to_iso(os.path.getmtime(ini))
                    parsed["path"] = ini
                    internals["smartgaga"].append(parsed)
                    findings.append(
                        Finding(
                            target="SmartGaGa (ProjectTitan)",
                            domain=DOMAIN_EMULATOR,
                            collector=self.name,
                            category="emulador_config_interna",
                            detail=f"SmartGaGa {ini} (render={parsed['render_mode'] or '?'}, root={parsed['root']}, jogos={','.join(parsed['games']) or '-'})",
                            weight=12,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"sgini:{ini.lower()}",
                            timestamp_utc=ts,
                            path=ini,
                        )
                    )
                except OSError:
                    pass

        # 4. Dual-boot Android-x86 / PhoenixOS / PrimeOS / BlissOS via bcdedit (somente leitura, requer Admin)
        if ctx.is_admin:
            rc, out, _err = run_subprocess_safe(["bcdedit", "/enum", "all"], timeout=10)
            if rc == 0 and out:
                checked += 1
                low_bcd = out.lower()
                for tok, lbl in (
                    ("phoenixos", "PhoenixOS"),
                    ("primeos", "PrimeOS"),
                    ("blissos", "BlissOS"),
                    ("android-x86", "Android-x86"),
                    ("darkmatter", "DarkMatter Android"),
                ):
                    if tok in low_bcd:
                        findings.append(
                            Finding(
                                target="Android-x86 / Phoenix / Prime / Bliss OS",
                                domain=DOMAIN_EMULATOR,
                                collector=self.name,
                                category="bcd_dualboot_android",
                                detail=f"Entrada de boot dual-boot '{lbl}' encontrada no BCD (bcdedit)",
                                weight=15,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"bcd:{tok}",
                            )
                        )
        else:
            restricted.append("BCD dual-boot (bcdedit /enum all — requer Admin)")

        ctx.internals_summary.update(internals)
        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} arquivos internos de emuladores (configs, macros, keymaps, logs) analisados",
            restricted_items=restricted,
        )
