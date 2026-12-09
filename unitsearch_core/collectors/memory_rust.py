"""Coletor [18]: Integração com o scanner de memória RAM em Rust (unitsearch_memscan.exe)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any, Callable, Optional

from ..models import (
    CollectorStatus,
    Finding,
    STATE_ERROR,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
)
from . import BaseCollector, ScanContext


def find_memscan_binary() -> Optional[str]:
    """Localiza rawsearcher_memscan.exe (com fallback legado unitsearch_memscan.exe)."""
    names = ("rawsearcher_memscan.exe", "unitsearch_memscan.exe")
    candidates: list[str] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", "")
        for nm in names:
            if meipass:
                candidates.append(os.path.join(meipass, nm))
            candidates.append(os.path.join(os.path.dirname(sys.executable), nm))
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for nm in names:
        candidates.extend([
            os.path.join(repo_root, "bin", nm),
            os.path.join(repo_root, "rust_memscan", "target", "release", nm),
            os.path.join(repo_root, "rust_memscan", "target", "debug", nm),
        ])
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


def run_rust_memscan(
    profile: str = "freefire",
    deep: bool = False,
    target_pid: Optional[int] = None,
    exclude_pids: Optional[list[int]] = None,
    progress_cb: Optional[Callable[[dict[str, Any]], None]] = None,
    timeout: int = 120,
) -> tuple[Optional[dict[str, Any]], str]:
    """Executa unitsearch_memscan.exe em modo somente leitura e retorna (json_dict, erro)."""
    exe = find_memscan_binary()
    if not exe:
        return None, "Binário Rust não encontrado (compile com .\\build_rust.ps1)"

    cmd = [exe, "--profile", profile, "--top", "30"]
    if deep:
        cmd.append("--deep")
    if target_pid is not None:
        cmd.extend(["--pid", str(target_pid)])
    for epid in exclude_pids or [os.getpid()]:
        cmd.extend(["--exclude-pid", str(epid)])
    if progress_cb is not None:
        cmd.append("--progress")

    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        if progress_cb is None:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags, check=False)
            raw_out = proc.stdout.decode("utf-8", errors="replace").strip()
            raw_err = proc.stderr.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0 or not raw_out:
                return None, raw_err or f"código de saída {proc.returncode}"
            return json.loads(raw_out), ""

        # Streaming de progresso NDJSON via stderr (para a GUI)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags,
        )
        assert proc.stderr is not None and proc.stdout is not None
        import threading

        stdout_chunks: list[bytes] = []

        def _drain_stdout() -> None:
            stdout_chunks.append(proc.stdout.read())

        t = threading.Thread(target=_drain_stdout, daemon=True)
        t.start()
        for raw_line in proc.stderr:
            txt = raw_line.decode("utf-8", errors="replace").strip()
            if txt.startswith("{"):
                try:
                    progress_cb(json.loads(txt))
                except json.JSONDecodeError:
                    pass
        t.join(timeout=timeout)
        proc.wait(timeout=10)
        raw_out = b"".join(stdout_chunks).decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 or not raw_out:
            return None, f"Falha no scanner Rust (exit={proc.returncode})"
        return json.loads(raw_out), ""
    except subprocess.TimeoutExpired:
        return None, f"Timeout ({timeout}s) no scanner de memória Rust"
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def convert_rust_findings(data: dict[str, Any], collector_name: str = "memory_rust") -> list[Finding]:
    """Converte a lista JSON `findings` do scanner Rust em `Finding`s canônicos."""
    out: list[Finding] = []
    for item in data.get("findings") or []:
        dom = str(item.get("domain") or "contextual")
        out.append(
            Finding(
                target=str(item.get("target") or "Memória RAM"),
                domain=dom,
                collector=collector_name,
                category=str(item.get("category") or "mem_achado"),
                detail=str(item.get("detail") or ""),
                weight=int(item.get("weight") or 4),
                confidence=str(item.get("confidence") or "media"),
                dedup_key=str(item.get("dedup_key") or ""),
                path=item.get("exe") or None,
                active_now=(dom != "contextual"),
                extra={
                    "pid": item.get("pid"),
                    "process_name": item.get("process_name"),
                    "address": item.get("address"),
                    "region_size": item.get("region_size"),
                    "encoding": item.get("encoding"),
                },
            )
        )
    return out


class RustMemoryCollector(BaseCollector):
    name = "memory_rust"
    label = "Memória RAM ampla via Rust (assinaturas, RWX e PE oculto)"
    requires_admin = False

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        if not ctx.config.enable_memory_rust:
            return False, "Desativado por --sem-memoria"
        if not find_memscan_binary():
            return False, "rawsearcher_memscan.exe não compilado (rode .\\build_rust.ps1)"
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        deep = bool(ctx.config.deep_memory or ctx.config.forense_total)
        # Exclui o PID do próprio Python para não ler nossas próprias strings de assinatura na RAM!
        excludes = [ctx.self_pid, os.getppid()]
        data, err = run_rust_memscan(
            profile=ctx.config.profile,
            deep=deep,
            exclude_pids=excludes,
            timeout=180 if deep else 90,
        )
        if data is None:
            return [], self.make_status(state=STATE_ERROR, message=err)

        ctx.memory_summary = data
        findings = convert_rust_findings(data, collector_name=self.name)
        st_info = data.get("stats") or {}
        scanned_mb = float(st_info.get("scanned_mb") or 0.0)
        p_scanned = int(st_info.get("processes_scanned") or 0)
        p_denied = int(st_info.get("processes_access_denied") or 0)
        regs = int(st_info.get("regions_checked") or 0)
        pe_n = int(st_info.get("total_unbacked_pe") or 0)

        msg = (
            f"{scanned_mb:.1f} MB lidos em {p_scanned} processos ({regs} regiões; "
            f"{pe_n} PE oculto; {data.get('workers', 1)} threads Rust)"
        )
        restricted: list[str] = []
        state = STATE_OK
        if not ctx.is_admin and p_denied > 0:
            state = STATE_PARTIAL_NO_ADMIN
            restricted.append(f"{p_denied} processos elevados/protegidos sem leitura de RAM (requer Admin)")
            msg += f" | {p_denied} sem acesso"

        return findings, self.make_status(
            state=state,
            items_checked=regs,
            findings_count=len(findings),
            message=msg,
            restricted_items=restricted,
        )
