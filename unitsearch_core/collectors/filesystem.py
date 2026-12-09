"""Coletor [12]: Varredura inteligente de arquivos com colapso de pasta e detecção PE anti-renomeação."""

from __future__ import annotations

import os

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_BYPASS_FF,
    DOMAIN_CONTEXTUAL,
    DOMAIN_MACRO,
    Finding,
    STATE_OK,
)
from ..parsers.pe_info import detect_renamed_binary, inspect_pe
from ..utils import is_hidden_or_system, read_zone_identifier, sha256_file, unix_to_iso
from . import BaseCollector, ScanContext

SKIP_DIRS = frozenset({
    "winsxs",
    "system volume information",
    "node_modules",
    ".git",
    "__pycache__",
    "$windows.~bt",
    "$windows.~ws",
    "servicing",
    "assembly",
    "installer",
    "driverstore",
    "package cache",
    "windowsapps",
    "shadercache",
    "dxcache",
    "glcache",
    "cache",
    "code cache",
    "gpucache",
})

VM_IMAGE_EXTS = frozenset({".vdi", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".ova", ".ovf"})
ANDROID_PKG_EXTS = frozenset({".apk", ".xapk", ".apkm", ".obb", ".ldbk"})
MACRO_EXTS = frozenset({".ahk", ".au3", ".amc"})

TYPICAL_ROOT_FOLDERS = (
    "LDPlayer", "LDPlayer3", "LDPlayer4", "LDPlayer9", "leidian", "XuanZhi", "ChangZhi",
    "BlueStacks", "BlueStacks_nxt", "BlueStacks_bgp64", "BlueStacks_msi2", "BlueStacks_msi5",
    "Microvirt", "MEmu", "Nox", "BigNox", "SmartGaGa", "ProjectTitan",
    "TxGameAssistant", "Temp\\TxGameDownload", "MuMu", "MuMuPlayerGlobal-12.0", "Netease",
    "PhoenixOS", "PrimeOS", "BlissOS", "Android", "AndroidOS", "KOPLAYER", "Droid4X", "Wakuoo",
    "Program Files\\TxGameAssistant", "Program Files\\BlueStacks_nxt", "Program Files\\BlueStacks_msi5",
    "Program Files\\Netease", "Program Files\\Microvirt", "Program Files\\LDPlayer",
    "Program Files (x86)\\SmartGaGa", "Program Files (x86)\\BigNox", "Program Files (x86)\\Nox",
    "Program Files (x86)\\BlueStacks", "Program Files (x86)\\MSI App Player",
    "Program Files (x86)\\TxGameAssistant", "Program Files (x86)\\Microvirt",
)


def _standard_roots(ctx: ScanContext) -> list[tuple[str, int]]:
    env = os.environ
    userprof = env.get("USERPROFILE", "")
    windir = env.get("WINDIR", r"C:\Windows")
    candidates: list[tuple[str | None, int]] = [
        (env.get("ProgramFiles"), 3),
        (env.get("ProgramFiles(x86)"), 3),
        (env.get("ProgramData"), 3),
        (env.get("LOCALAPPDATA"), 3),
        (env.get("APPDATA"), 3),
        (os.path.join(userprof, "AppData", "LocalLow") if userprof else None, 2),
        (env.get("TEMP"), 3),
        (os.path.join(windir, "Temp"), 2),
        (os.path.join(userprof, "Desktop") if userprof else None, 4),
        (os.path.join(userprof, "Downloads") if userprof else None, 4),
        (os.path.join(userprof, "Documents") if userprof else None, 3),
        (os.path.join(userprof, "Saved Games") if userprof else None, 2),
        (os.path.join(userprof, ".android") if userprof else None, 3),
        (os.path.join(env.get("PUBLIC", r"C:\Users\Public"), "Desktop"), 3),
    ]
    # Raízes típicas de emuladores em TODOS os discos montados (C:\, D:\, E:\, pendrives...)
    for drv in ctx.drives:
        root = drv["root"]
        for rel in TYPICAL_ROOT_FOLDERS:
            p = os.path.join(root, rel)
            if os.path.isdir(p):
                candidates.append((p, 2))
        # Também olha nível 1 de cada disco extra (ex.: D:\EmuladorOculto)
        if not root.upper().startswith("C:"):
            candidates.append((root, 2))

    seen: set[str] = set()
    out: list[tuple[str, int]] = []
    for p, depth in candidates:
        if not p or not os.path.isdir(p):
            continue
        norm = os.path.normpath(p).lower()
        if norm not in seen:
            seen.add(norm)
            out.append((os.path.normpath(p), depth))
    return out


class FilesystemCollector(BaseCollector):
    name = "filesystem"
    label = "Arquivos, pastas, imagens virtuais, APKs e PE anti-renomeação"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        pe_inspected = 0
        max_pe = ctx.config.max_pe_inspect_files
        max_hash_bytes = ctx.config.max_hash_mb * 1024 * 1024

        userprof = os.environ.get("USERPROFILE", "")
        risky_pe_roots = tuple(
            os.path.normpath(p).lower()
            for p in (
                os.path.join(userprof, "Downloads") if userprof else "",
                os.path.join(userprof, "Desktop") if userprof else "",
                os.environ.get("TEMP", ""),
                os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp"),
            )
            if p and os.path.isdir(p)
        )

        # Se a raiz em si já é uma pasta típica de emulador (ex.: C:\LDPlayer), registra direto!
        deep = ctx.config.deep_disk or ctx.config.forense_total
        if deep:
            roots = [(d["root"], ctx.config.max_depth) for d in ctx.drives if d["type"] in ("FIXED", "REMOVABLE")]
            # Garante também pastas padrão com profundidade segura
            seen_r = {r[0].lower() for r in roots}
            for p, dp in _standard_roots(ctx):
                if p.lower() not in seen_r:
                    roots.append((p, dp))
        else:
            roots = _standard_roots(ctx)

        visited_dirs: set[str] = set()

        def _inspect_candidate_pe(fpath: str, fname: str, mtime_iso: str | None) -> None:
            nonlocal pe_inspected
            if pe_inspected >= max_pe:
                return
            pe_inspected += 1
            pe = inspect_pe(fpath)
            if not pe:
                return
            renamed = detect_renamed_binary(fpath, pe)
            pe_hits = ctx.signatures.match_pe_info(pe, context=fpath)
            if renamed and pe_hits:
                sha_hex = sha256_file(fpath, max_bytes=max_hash_bytes)
                for ph in pe_hits:
                    findings.append(
                        Finding(
                            target=ph.rule.name,
                            domain=ph.rule.domain,
                            collector="pe_rename",
                            category="arquivo_pe_renomeado",
                            detail=(
                                f"BINÁRIO RENOMEADO EM DISCO: '{fname}' possui "
                                f"OriginalFilename='{renamed['original_filename']}' "
                                f"Product='{renamed['product_name']}' -> {fpath}"
                            ),
                            weight=18,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"pe_disk:{ph.rule.name}:{fpath.lower()}",
                            timestamp_utc=mtime_iso,
                            path=fpath,
                            sha256=sha_hex,
                            pe_info=pe,
                        )
                    )
                findings.append(
                    Finding(
                        target="Executável Renomeado (Anti-Detecção)",
                        domain=DOMAIN_ANTIFORENSICS,
                        collector="pe_rename",
                        category="arquivo_ocultacao_nome",
                        detail=f"Arquivo '{fname}' disfarça '{renamed['original_filename']}' em {fpath}",
                        weight=12,
                        confidence=CONF_DEFINITIVE,
                        dedup_key=f"af_pe_disk:{fpath.lower()}",
                        timestamp_utc=mtime_iso,
                        path=fpath,
                        sha256=sha_hex,
                    )
                )
            if ctx.signatures.known_hashes:
                sha_hex = sha256_file(fpath, max_bytes=max_hash_bytes)
                hm = ctx.signatures.lookup_hash(sha_hex)
                if hm:
                    findings.append(
                        Finding(
                            target=hm["target"],
                            domain=hm["domain"],
                            collector=self.name,
                            category="hash_sha256_disco",
                            detail=f"SHA-256 conhecido em disco: {fpath} {hm.get('note', '')}".strip(),
                            weight=18,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"hash_disk:{sha_hex}",
                            timestamp_utc=mtime_iso,
                            path=fpath,
                            sha256=sha_hex,
                        )
                    )

        for root_path, max_d in roots:
            # Testa a própria pasta raiz quando for pasta específica (ex.: C:\LDPlayer)
            root_base = os.path.basename(root_path.rstrip("\\"))
            if root_base:
                rh = ctx.signatures.match_basename(root_base, full_context=root_path)
                for h in rh:
                    if not h.is_generic:
                        hid, sys_f = is_hidden_or_system(root_path)
                        flags_s = " [OCULTO]" if (hid or sys_f) else ""
                        if h.rule.domain == "emulador":
                            ctx.remember_emulator_dir(h.rule.name, root_path)
                        try:
                            mt = unix_to_iso(os.path.getmtime(root_path))
                        except OSError:
                            mt = None
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="pasta_oculta" if flags_s else "pasta_instalacao",
                                detail=f"Pasta: {root_path}{flags_s}",
                                weight=7 if flags_s else (5 if h.rule.domain != "contextual" else 1),
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"dir:{h.rule.name}:{root_path.lower()}",
                                timestamp_utc=mt,
                                path=root_path,
                            )
                        )

            base_sep = root_path.rstrip("\\").count("\\")
            for cur, dirs, files in os.walk(root_path, topdown=True, followlinks=False, onerror=lambda _e: None):
                cur_low = os.path.normpath(cur).lower()
                if cur_low in visited_dirs or ctx.is_self(path=cur):
                    dirs[:] = []
                    continue
                visited_dirs.add(cur_low)

                depth = cur.rstrip("\\").count("\\") - base_sep
                in_risky_pe = any(cur_low == rr or cur_low.startswith(rr + "\\") for rr in risky_pe_roots)

                # Avalia subdiretórios com COLAPSO (se casar uma pasta de emulador, registra 1x e não despeja 5.000 filhos!)
                kept_dirs: list[str] = []
                for dname in dirs:
                    dlow = dname.lower()
                    # Pula pastas pesadas do sistema (mas $Recycle.Bin é analisado em recycle_lnk.py via $I*!)
                    if dlow in SKIP_DIRS or dlow == "$recycle.bin":
                        continue
                    full_d = os.path.join(cur, dname)
                    if ctx.is_self(path=full_d):
                        continue
                    checked += 1

                    # Só casa no basename / path_regex final da pasta (sem herdar match do pai)
                    dhits = ctx.signatures.match_basename(dname, full_context=full_d)
                    if not dhits and dlow in ("avd", "play games", "emulator"):
                        dhits = ctx.signatures.match_path(full_d, check_basename_exe=False)

                    collapsed = False
                    for h in dhits:
                        if h.is_generic:
                            continue
                        hid, sys_f = is_hidden_or_system(full_d)
                        flags_s = " [OCULTO]" if (hid or sys_f) else ""
                        try:
                            mt = unix_to_iso(os.path.getmtime(full_d))
                        except OSError:
                            mt = None
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="pasta_oculta" if flags_s else "pasta_detectada",
                                detail=f"Pasta: {full_d}{flags_s}",
                                weight=7 if flags_s else (5 if h.rule.domain != "contextual" else 1),
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"dir:{h.rule.name}:{full_d.lower()}",
                                timestamp_utc=mt,
                                path=full_d,
                            )
                        )
                        if h.rule.domain == "emulador":
                            ctx.remember_emulator_dir(h.rule.name, full_d)
                            collapsed = True  # emulator_internals.py inspecionará configs/logs/macros!
                        elif h.rule.domain == DOMAIN_CONTEXTUAL:
                            collapsed = True

                    if not collapsed and depth < max_d:
                        kept_dirs.append(dname)
                dirs[:] = kept_dirs

                # Avalia arquivos apenas pelo basename
                for fname in files:
                    checked += 1
                    fpath = os.path.join(cur, fname)
                    if ctx.is_self(path=fpath):
                        continue
                    flow = fname.lower()
                    _stem, ext = os.path.splitext(flow)

                    fhits = ctx.signatures.match_basename(fname, full_context=fpath)
                    if fhits:
                        try:
                            st = os.stat(fpath)
                            mt = unix_to_iso(st.st_mtime)
                            sz = st.st_size
                        except OSError:
                            mt = None
                            sz = 0
                        hid, sys_f = is_hidden_or_system(fpath)
                        flags_s = " [OCULTO]" if (hid or sys_f) else ""
                        zone = read_zone_identifier(fpath) if in_risky_pe else {}
                        url_s = f" | origem={zone['HostUrl'][:120]}" if zone.get("HostUrl") else ""
                        sha_hex = sha256_file(fpath, max_bytes=max_hash_bytes) if (ext in (".exe", ".dll", ".sys") and sz <= max_hash_bytes) else None

                        for h in fhits:
                            is_gen = h.is_generic
                            w = 1 if is_gen else (6 if flags_s else (4 if h.rule.domain != "contextual" else 1))
                            c = CONF_LOW if is_gen else (CONF_HIGH if h.match_kind in ("exact_exe", "driver") else CONF_MEDIUM)
                            if h.rule.domain == DOMAIN_CONTEXTUAL:
                                c = CONF_INFO
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="arquivo_oculto" if flags_s else f"arquivo_{h.match_kind}",
                                    detail=f"{fpath}{flags_s} ({sz / 1024:.0f} KB){url_s}",
                                    weight=w,
                                    confidence=c,
                                    dedup_key=f"file:{h.rule.name}:{fpath.lower()}",
                                    timestamp_utc=mt,
                                    path=fpath,
                                    sha256=sha_hex,
                                    is_generic=is_gen,
                                )
                            )
                        continue

                    # Imagens de disco virtual (.vdi, .vmdk, .vhd, .vhdx, .qcow2, .ova)
                    if ext in VM_IMAGE_EXTS:
                        # Ignora discos nativos do WSL, Docker Desktop e antivírus (Bitdefender/Sandbox)
                        is_known_benign_vhd = any(
                            b in cur_low
                            for b in (
                                "\\program files\\wsl",
                                "\\docker\\wsl\\",
                                "\\bitdefender\\",
                                "\\kaspersky",
                                "\\avast",
                                "\\windows\\system32\\config",
                            )
                        ) or (flow == "ext4.vhdx" and "\\appdata\\local\\packages\\" in cur_low)
                        if is_known_benign_vhd:
                            continue
                        is_android_img = any(
                            k in flow
                            for k in (
                                "android", "android_data", "android_root", "userdata-qemu",
                                "sdcard", "leidian", "bluestacks", "bstk", "nox", "memu",
                                "mumu", "projecttitan", "smartgaga", "phoenixos", "primeos", "blissos",
                            )
                        )
                        try:
                            st = os.stat(fpath)
                            sz_mb = st.st_size / (1024 * 1024)
                            mt = unix_to_iso(st.st_mtime)
                        except OSError:
                            sz_mb = 0
                            mt = None
                        if sz_mb >= 10:  # Evita mini-arquivos de teste
                            findings.append(
                                Finding(
                                    target="Imagem de Disco Virtual (VM / Emulador)",
                                    domain="espelhamento_vm" if is_android_img else DOMAIN_CONTEXTUAL,
                                    collector=self.name,
                                    category="imagem_disco_vm",
                                    detail=f"Imagem {ext}: {fpath} ({sz_mb:.0f} MB)",
                                    weight=5 if is_android_img else 2,
                                    confidence=CONF_MEDIUM if is_android_img else CONF_INFO,
                                    dedup_key=f"vmimg:{fpath.lower()}",
                                    timestamp_utc=mt,
                                    path=fpath,
                                )
                            )
                    # Pacotes Android soltos (.apk, .xapk, .apkm, .obb, .ldbk)
                    elif ext in ANDROID_PKG_EXTS:
                        try:
                            mt = unix_to_iso(os.path.getmtime(fpath))
                            sz_mb = os.path.getsize(fpath) / (1024 * 1024)
                        except OSError:
                            mt = None
                            sz_mb = 0
                        is_ff_pkg = any(k in flow for k in ("freefire", "free_fire", "free fire", "ffh4x", "garena", "bypass", "mod", "xit", "gameguardian", "magisk"))
                        findings.append(
                            Finding(
                                target="Artefato Free Fire / Battle Royale (APK / OBB / Libs)" if is_ff_pkg else "Pacote Android (APK/OBB) em Disco",
                                domain=DOMAIN_BYPASS_FF if is_ff_pkg else DOMAIN_CONTEXTUAL,
                                collector=self.name,
                                category="pacote_android",
                                detail=f"Arquivo {ext}: {fpath} ({sz_mb:.1f} MB)",
                                weight=7 if is_ff_pkg else 3,
                                confidence=CONF_HIGH if is_ff_pkg else CONF_INFO,
                                dedup_key=f"apk:{fpath.lower()}",
                                timestamp_utc=mt,
                                path=fpath,
                            )
                        )
                    # Scripts de macro (.ahk, .au3, .amc)
                    elif ext in MACRO_EXTS:
                        try:
                            mt = unix_to_iso(os.path.getmtime(fpath))
                        except OSError:
                            mt = None
                        findings.append(
                            Finding(
                                target="Scripts de Macro (.ahk / .au3 / .amc)",
                                domain=DOMAIN_MACRO,
                                collector=self.name,
                                category="script_macro",
                                detail=f"Script de macro {ext}: {fpath}",
                                weight=6,
                                confidence=CONF_MEDIUM,
                                dedup_key=f"macro_file:{fpath.lower()}",
                                timestamp_utc=mt,
                                path=fpath,
                            )
                        )
                    # Arquivos .reg suspeitos em pastas do usuário (packs de Regedit FF)
                    elif ext == ".reg" and in_risky_pe and ctx.config.profile == "freefire":
                        try:
                            with open(fpath, "rb") as rf:
                                sample = rf.read(8192)
                            txt = sample.decode("utf-16-le" if sample.startswith(b"\xff\xfe") else "utf-8", errors="ignore").lower()
                            if "control panel\\mouse" in txt or "touchprediction" in txt or "smoothmouseycurve" in txt:
                                findings.append(
                                    Finding(
                                        target="Regedit Free Fire (Arquivo / Pack)",
                                        domain=DOMAIN_BYPASS_FF,
                                        collector=self.name,
                                        category="arquivo_reg_mouse",
                                        detail=f"Arquivo .reg altera Control Panel\\Mouse / TouchPrediction: {fpath}",
                                        weight=10,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"regfile:{fpath.lower()}",
                                        timestamp_utc=unix_to_iso(os.path.getmtime(fpath)),
                                        path=fpath,
                                    )
                                )
                        except OSError:
                            pass
                    # Inspeção PE anti-renomeação para .exe/.dll soltos em Downloads / Desktop / Temp
                    elif in_risky_pe and ext in (".exe", ".dll"):
                        try:
                            mt = unix_to_iso(os.path.getmtime(fpath))
                        except OSError:
                            mt = None
                        _inspect_candidate_pe(fpath, fname, mt)

        mode_txt = "disco inteiro" if deep else "pastas alvo + raízes típicas"
        return findings, self.make_status(
            state=STATE_OK,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} itens ({mode_txt}) + {pe_inspected} cabeçalhos PE anti-renomeação verificados",
        )
