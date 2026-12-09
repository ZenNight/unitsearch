"""Coletor [1]: Processos em execução, cmdline, DLLs, janelas, PE rename, Authenticode e SHA-256."""

from __future__ import annotations

import os
from typing import Any

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_LOW,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_ANTIFORENSICS,
    DOMAIN_CHEAT,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..parsers.pe_info import detect_renamed_binary, inspect_pe
from ..utils import sha256_file
from ..win32_api import iter_processes, list_windows, verify_authenticode
from . import BaseCollector, ScanContext


class ProcessesCollector(BaseCollector):
    name = "processes"
    label = "Processos, DLLs, janelas e anti-renomeação PE"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        procs = iter_processes(include_modules=True)
        ctx.processes_cache = procs
        ctx.pid_to_name = {p["pid"]: p["name"] for p in procs}

        removable_roots = tuple(
            d["root"].lower() for d in ctx.drives if d["type"] == "REMOVABLE"
        )
        windir = os.environ.get("WINDIR", r"C:\Windows").lower()
        temp_dirs = tuple(
            os.path.normpath(p).lower()
            for p in (os.environ.get("TEMP"), os.environ.get("TMP"), os.path.join(windir, "Temp"))
            if p
        )

        pe_cache: dict[str, dict[str, str]] = {}
        signer_cache: dict[str, dict[str, Any]] = {}
        access_denied_count = 0
        checked = 0
        max_hash_bytes = ctx.config.max_hash_mb * 1024 * 1024

        def _get_pe(p: str) -> dict[str, str]:
            lp = p.lower()
            if lp not in pe_cache:
                pe_cache[lp] = inspect_pe(p)
            return pe_cache[lp]

        def _get_signer(p: str) -> dict[str, Any]:
            lp = p.lower()
            if lp not in signer_cache:
                signer_cache[lp] = verify_authenticode(p)
            return signer_cache[lp]

        for proc in procs:
            pid = proc["pid"]
            name = proc["name"] or ""
            exe = proc["exe"] or ""
            cmdline = proc["cmdline"] or ""
            modules = proc["modules"] or []

            if pid <= 4 or ctx.is_self(path=exe, pid=pid):
                continue
            checked += 1
            if proc.get("access_denied"):
                access_denied_count += 1

            low_exe = exe.lower()
            file_exists = bool(exe and os.path.isfile(exe))

            # 1. Processo cujo executável não existe mais em disco (execução e deleção)
            if exe and not file_exists and not low_exe.startswith("\\device\\"):
                findings.append(
                    Finding(
                        target="Integridade de Processos",
                        domain=DOMAIN_ANTIFORENSICS,
                        collector=self.name,
                        category="processo_exe_apagado",
                        detail=f"Processo rodando cujo binário não existe em disco: {name} (PID {pid}) -> {exe}",
                        weight=10,
                        confidence=CONF_HIGH,
                        dedup_key=f"deleted_exe:{low_exe}",
                        path=exe,
                        active_now=True,
                        extra={"pid": pid, "cmdline": cmdline[:400]},
                    )
                )

            # 2. Match por nome de executável / caminho / cmdline
            hits = []
            hits.extend(ctx.signatures.match_exe_name(name, context=f"{exe} {cmdline}"))
            if exe:
                hits.extend(ctx.signatures.match_path(exe))
            if cmdline:
                hits.extend(ctx.signatures.match_cmdline(cmdline))
            hits = ctx.signatures.disambiguate_hits(hits, f"{exe} {cmdline}")

            pe_info: dict[str, str] = {}
            signer: dict[str, Any] = {}
            sha_hex = None

            # Inspeciona PE de todos os processos fora de Windows\System32 para capturar renomeados!
            in_sys32 = low_exe.startswith(windir + "\\system32\\") or low_exe.startswith(windir + "\\syswow64\\")
            if file_exists and (hits or not in_sys32):
                pe_info = _get_pe(exe)

                # Match em metadados PE (CompanyName / ProductName / OriginalFilename)
                pe_hits = ctx.signatures.match_pe_info(pe_info, context=exe)
                renamed = detect_renamed_binary(exe, pe_info)

                if renamed and pe_hits:
                    signer = _get_signer(exe)
                    sha_hex = sha256_file(exe, max_bytes=max_hash_bytes)
                    for ph in pe_hits:
                        findings.append(
                            Finding(
                                target=ph.rule.name,
                                domain=ph.rule.domain,
                                collector="pe_rename",
                                category="executavel_renomeado_ativo",
                                detail=(
                                    f"BINÁRIO RENOMEADO EM EXECUÇÃO: '{renamed['disk_name']}' (PID {pid}) "
                                    f"possui OriginalFilename='{renamed['original_filename']}' "
                                    f"Product='{renamed['product_name']}' Company='{renamed['company_name']}' -> {exe}"
                                ),
                                weight=20,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"pe_rename_live:{ph.rule.name}:{low_exe}",
                                path=exe,
                                sha256=sha_hex,
                                pe_info=pe_info,
                                signer=signer,
                                active_now=True,
                                extra={"pid": pid, "renamed": renamed, "cmdline": cmdline[:400]},
                            )
                        )
                    findings.append(
                        Finding(
                            target="Executável Renomeado (Anti-Detecção)",
                            domain=DOMAIN_ANTIFORENSICS,
                            collector="pe_rename",
                            category="tentativa_ocultacao_nome",
                            detail=f"'{renamed['disk_name']}' (PID {pid}) disfarça '{renamed['original_filename']}' ({exe})",
                            weight=14,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"af_rename:{low_exe}",
                            path=exe,
                            sha256=sha_hex,
                            active_now=True,
                        )
                    )
                elif pe_hits and not hits:
                    hits = pe_hits

            # Checa hash customizado (--assinaturas-extra) para processos suspeitos ou em caminhos voláteis
            in_risky_dir = bool(
                low_exe
                and (
                    any(low_exe.startswith(td + "\\") for td in temp_dirs)
                    or "\\$recycle.bin\\" in low_exe
                    or any(low_exe.startswith(rr) for rr in removable_roots)
                )
            )
            if file_exists and (hits or (in_risky_dir and ctx.signatures.known_hashes)):
                if sha_hex is None:
                    sha_hex = sha256_file(exe, max_bytes=max_hash_bytes)
                h_match = ctx.signatures.lookup_hash(sha_hex)
                if h_match:
                    findings.append(
                        Finding(
                            target=h_match["target"],
                            domain=h_match["domain"],
                            collector=self.name,
                            category="hash_sha256_ativo",
                            detail=f"SHA-256 conhecido em execução: {name} (PID {pid}) {exe} {h_match.get('note', '')}".strip(),
                            weight=20,
                            confidence=CONF_DEFINITIVE,
                            dedup_key=f"hash_live:{sha_hex}",
                            path=exe,
                            sha256=sha_hex,
                            pe_info=pe_info or None,
                            active_now=True,
                        )
                    )

            # Verifica Authenticode de processos que bateram assinatura (ou em $Recycle.Bin / USB / Temp suspeito)
            if hits:
                if file_exists and not signer:
                    signer = _get_signer(exe)
                if file_exists and sha_hex is None:
                    sha_hex = sha256_file(exe, max_bytes=max_hash_bytes)
                for h in hits:
                    is_gen = h.is_generic
                    # Se for genérico assinado pela Microsoft em System32, ignora
                    if is_gen and in_sys32 and signer.get("status") == "valid" and "microsoft" in signer.get("subject", "").lower():
                        continue
                    weight = 2 if is_gen else (12 if h.match_kind in ("exact_exe", "pe", "signer") else 8)
                    conf = CONF_LOW if is_gen else (CONF_DEFINITIVE if h.match_kind in ("exact_exe", "pe") else CONF_HIGH)
                    sig_txt = f" | assinatura={signer.get('status')} ({signer.get('subject')})" if signer.get("subject") else (
                        f" | assinatura={signer.get('status')}" if signer else ""
                    )
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category=f"processo_{h.match_kind}",
                            detail=f"{name} (PID {pid}) -> {exe or cmdline}{sig_txt}",
                            weight=weight,
                            confidence=conf,
                            dedup_key=f"proc:{h.rule.name}:{name.lower()}:{low_exe}",
                            path=exe or None,
                            sha256=sha_hex,
                            pe_info=pe_info or None,
                            signer=signer or None,
                            is_generic=is_gen,
                            active_now=not is_gen,
                            extra={"pid": pid, "ppid": proc["ppid"], "match": h.matched_token, "cmdline": cmdline[:400]},
                        )
                    )
                    if exe and h.rule.domain == "emulador":
                        ctx.remember_emulator_dir(h.rule.name, os.path.dirname(exe))
            elif file_exists and "\\$recycle.bin\\" in low_exe:
                signer = _get_signer(exe)
                sha_hex = sha256_file(exe, max_bytes=max_hash_bytes)
                findings.append(
                    Finding(
                        target="Execução em Local Anômalo",
                        domain=DOMAIN_CHEAT,
                        collector=self.name,
                        category="processo_lixeira",
                        detail=f"Processo rodando diretamente da Lixeira: {name} (PID {pid}) -> {exe} (assinatura={signer.get('status')})",
                        weight=12,
                        confidence=CONF_HIGH,
                        dedup_key=f"recycle_proc:{low_exe}",
                        path=exe,
                        sha256=sha_hex,
                        signer=signer,
                        active_now=True,
                    )
                )
            elif file_exists and any(low_exe.startswith(rr) for rr in removable_roots):
                signer = _get_signer(exe)
                if signer.get("status") != "valid":
                    findings.append(
                        Finding(
                            target="Execução em Unidade Removível (USB)",
                            domain="contextual",
                            collector=self.name,
                            category="processo_usb",
                            detail=f"Binário não assinado rodando de pendrive/USB: {name} (PID {pid}) -> {exe}",
                            weight=4,
                            confidence=CONF_INFO,
                            dedup_key=f"usb_proc:{low_exe}",
                            path=exe,
                            signer=signer,
                            active_now=False,
                        )
                    )

            # Verifica assinatura Authenticode de processos não-Microsoft mesmo sem match de nome
            if not hits and file_exists and not in_sys32 and pe_info:
                # Apenas se tiver indicador suspeito no ProductName/Company ou em pasta volátil
                if in_risky_dir:
                    signer = _get_signer(exe)
                    if signer.get("subject"):
                        s_hits = ctx.signatures.match_signer(signer["subject"], context=exe)
                        for sh in s_hits:
                            findings.append(
                                Finding(
                                    target=sh.rule.name,
                                    domain=sh.rule.domain,
                                    collector=self.name,
                                    category="processo_certificado",
                                    detail=f"Certificado '{signer['subject']}' em {name} (PID {pid}) -> {exe}",
                                    weight=12,
                                    confidence=CONF_DEFINITIVE,
                                    dedup_key=f"proc_cert:{sh.rule.name}:{low_exe}",
                                    path=exe,
                                    signer=signer,
                                    active_now=True,
                                )
                            )

            # 3. DLLs / Módulos carregados (captura injeção de DLL e emuladores renomeados!)
            if modules:
                seen_dll_targets: set[tuple[str, str]] = set()
                for mod in modules:
                    if not mod or mod.lower() == low_exe:
                        continue
                    dll_hits = ctx.signatures.match_dll(mod)
                    for dh in dll_hits:
                        dk = (dh.rule.name, os.path.basename(mod).lower())
                        if dk in seen_dll_targets:
                            continue
                        seen_dll_targets.add(dk)
                        findings.append(
                            Finding(
                                target=dh.rule.name,
                                domain=dh.rule.domain,
                                collector=self.name,
                                category="dll_carregada",
                                detail=f"DLL '{os.path.basename(mod)}' carregada em {name} (PID {pid}) -> {mod}",
                                weight=10,
                                confidence=CONF_HIGH,
                                dedup_key=f"dll:{dh.rule.name}:{pid}:{os.path.basename(mod).lower()}",
                                path=mod,
                                active_now=True,
                                extra={"host_process": name, "pid": pid},
                            )
                        )

        # 4. Janelas top-level (título e classe de janela)
        for win in list_windows():
            wpid = win["pid"]
            if ctx.is_self(pid=wpid):
                continue
            title = win["title"]
            cls_name = win["class_name"]
            w_hits = ctx.signatures.match_window(title, cls_name)
            if not w_hits:
                continue
            pname = ctx.pid_to_name.get(wpid, "?")
            # Evita falso positivo em aba de navegador/editor mostrando o título de pesquisa
            if pname.lower() in (
                "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
                "vivaldi.exe", "code.exe", "cursor.exe", "windowsterminal.exe",
                "powershell.exe", "cmd.exe", "explorer.exe", "notepad.exe",
            ):
                continue
            for wh in w_hits:
                findings.append(
                    Finding(
                        target=wh.rule.name,
                        domain=wh.rule.domain,
                        collector=self.name,
                        category="janela_ativa",
                        detail=f"Janela título='{title}' classe='{cls_name}' (processo={pname}, PID {wpid}, visível={win['visible']})",
                        weight=8,
                        confidence=CONF_MEDIUM if not wh.matched_token.startswith("||") else CONF_HIGH,
                        dedup_key=f"win:{wh.rule.name}:{wpid}:{cls_name.lower()}",
                        active_now=True,
                        extra={"pid": wpid, "title": title, "class_name": cls_name},
                    )
                )

        restricted = []
        state = STATE_OK
        msg = f"{checked} processos inspecionados"
        if not ctx.is_admin and access_denied_count > 0:
            state = STATE_PARTIAL_NO_ADMIN
            restricted.append(f"{access_denied_count} processos elevados/sistema sem leitura de cmdline/DLLs")
            msg += f" ({access_denied_count} com acesso restrito sem Admin)"

        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=msg,
            restricted_items=restricted,
        )
