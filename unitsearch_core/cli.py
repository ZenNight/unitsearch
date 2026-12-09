"""Interface de linha de comando (CLI) do UnitSearch v2.0."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from typing import Optional

from . import __version__
from .collectors import BaseCollector
from .engine import run_scan
from .models import (
    CollectorStatus,
    OVERALL_ANTIFORENSICS,
    OVERALL_DETECTED,
    STATE_ERROR,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
    ScanConfig,
)
from .reporters.console import AnsiPalette, print_banner, print_report
from .reporters.html_reporter import write_html_report
from .reporters.json_reporter import verify_json_report, write_json_report
from .win32_api import is_admin, is_launched_in_own_console, relaunch_elevated


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="rawsearcher",
        description=(
            "RAWSearcher v1.0 — Auditoria forense somente leitura de emuladores Android, "
            "bypasses, cheats, macros, memória RAM (Rust) e sinais anti-forense para Windows 10/11."
        ),
    )
    ap.add_argument(
        "--perfil",
        choices=("freefire", "generico"),
        default="freefire",
        help="Perfil de assinaturas (padrão: freefire — inclui SmartGaGa, bypass, regedit mouse e macros FF)",
    )
    ap.add_argument(
        "--forense-total",
        action="store_true",
        help="Ativa modo completo: disco inteiro (--profundo) + USN Journal + downloads de navegadores + Amcache (VSS existente)",
    )
    ap.add_argument("--profundo", action="store_true", help="Varre todos os discos fixos/removíveis (mais demorado)")
    ap.add_argument("--profundidade", type=int, default=8, help="Profundidade máxima na varredura --profundo (padrão: 8)")
    ap.add_argument("--usn", action="store_true", help="Ativa leitura do NTFS USN Journal (requer Admin)")
    ap.add_argument("--navegadores", action="store_true", help="Ativa leitura somente leitura do histórico de downloads de navegadores")
    ap.add_argument("--amcache", action="store_true", help="Ativa leitura de Amcache.hve via Shadow Copies existentes (requer Admin)")
    ap.add_argument("--amcache-arquivo", metavar="PATH", help="Analisa um arquivo Amcache.hve offline informado")
    ap.add_argument(
        "--criar-vss",
        action="store_true",
        help="(Opt-in explícito, Admin) Cria e remove snapshot VSS temporário caso não haja Shadow Copy para Amcache.hve",
    )
    ap.add_argument("--sem-adb", action="store_true", help="Desativa consulta ADB somente leitura mesmo se porta 5037 estiver aberta")
    ap.add_argument("--sem-memoria", action="store_true", help="Desativa o scanner amplo de memória RAM em Rust")
    ap.add_argument("--memoria-profunda", action="store_true", help="Aumenta o orçamento de leitura de RAM do motor Rust (até 512 MB/proc, 4 GB total)")
    ap.add_argument("--gui", action="store_true", help="Abre a interface gráfica interativa (desktop Windows)")
    ap.add_argument("--ultimos-dias", type=int, default=30, help="Janela em dias para Event Logs e USN Journal (padrão: 30)")
    ap.add_argument("--destaque-dias", type=int, default=7, help="Janela em dias para marcar uso como RECENTE (padrão: 7)")
    ap.add_argument("--assinaturas-extra", metavar="JSON", help="Arquivo JSON externo com hashes SHA-256 e regras adicionais")
    ap.add_argument("--json", metavar="PATH", help="Salva relatório JSON v1.0 (com integridade SHA-256)")
    ap.add_argument("--html", metavar="PATH", help="Salva dashboard HTML interativo offline")
    ap.add_argument("--verificar-json", metavar="PATH", help="Verifica a integridade SHA-256 de um relatório JSON gerado anteriormente")
    ap.add_argument("--elevar", action="store_true", help="Solicita elevação UAC para executar como Administrador")
    ap.add_argument("--sem-cor", action="store_true", help="Desativa cores ANSI na saída do terminal")
    ap.add_argument("--silencioso", action="store_true", help="Suprime progresso passo a passo")
    ap.add_argument("--max-timeline", type=int, default=200, help="Máximo de eventos na linha do tempo (padrão: 200)")
    ap.add_argument("--versao", action="version", version=f"RAWSearcher {__version__}")
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    if os.name != "nt":
        print("Este sistema forense foi projetado exclusivamente para Windows 10/11.", file=sys.stderr)
        return 2

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    ap = build_parser()
    args = ap.parse_args(raw_argv)

    # Modo verificação de integridade JSON
    if args.verificar_json:
        ok, msg, stored, computed = verify_json_report(args.verificar_json)
        print(msg)
        if stored:
            print(f"  Hash registrado : {stored}")
        if computed:
            print(f"  Hash calculado  : {computed}")
        return 0 if ok else 1

    # Solicitação explícita de elevação UAC
    if args.elevar and not is_admin():
        if relaunch_elevated(raw_argv):
            return 0
        print("Não foi possível elevar via UAC; continuando com privilégios atuais.", file=sys.stderr)

    # Abre a interface gráfica se --gui ou duplo-clique no .exe sem argumentos
    auto_interactive = (len(raw_argv) == 0) and is_launched_in_own_console()
    if args.gui or auto_interactive:
        try:
            from .gui import launch_gui
            return launch_gui()
        except Exception as exc:
            if args.gui:
                print(f"Falha ao abrir a interface gráfica: {exc}", file=sys.stderr)
                return 2
            # Fallback para CLI se tkinter estiver indisponível no duplo-clique

    json_out = args.json
    html_out = args.html
    if auto_interactive:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        host = os.environ.get("COMPUTERNAME", "PC")
        if not html_out:
            html_out = os.path.abspath(f"relatorio_rawsearcher_{host}_{stamp}.html")
        if not json_out:
            json_out = os.path.abspath(f"relatorio_rawsearcher_{host}_{stamp}.json")

    config = ScanConfig(
        profile=args.perfil,
        forense_total=args.forense_total,
        deep_disk=args.profundo,
        max_depth=max(1, args.profundidade),
        enable_usn=args.usn,
        enable_browsers=args.navegadores,
        enable_amcache=args.amcache,
        amcache_file=args.amcache_arquivo,
        create_vss=args.criar_vss,
        enable_adb=not args.sem_adb,
        enable_memory_rust=not args.sem_memoria,
        deep_memory=args.memoria_profunda,
        recent_days=max(1, args.ultimos_dias),
        highlight_days=max(1, args.destaque_dias),
        extra_signatures_path=args.assinaturas_extra,
        json_path=json_out,
        html_path=html_out,
        no_color=args.sem_cor,
        quiet=args.silencioso,
        max_timeline=max(10, args.max_timeline),
    )

    pal = AnsiPalette(enabled=not config.no_color)
    if not config.quiet:
        print_banner(pal, __version__, config.profile, config.mode_label, is_admin())

    def _progress(idx: int, total: int, col: BaseCollector, status: Optional[CollectorStatus]) -> None:
        if config.quiet:
            return
        prefix = f"[{idx:02d}/{total:02d}]"
        if status is None:
            print(f"{pal.dim(prefix)} {col.label}...", flush=True)
        else:
            if status.state == STATE_SKIPPED:
                print(f"{pal.dim(prefix)} {col.label}...", flush=True)
            if status.state == STATE_OK:
                tag = pal.green("OK")
            elif status.state == STATE_PARTIAL_NO_ADMIN:
                tag = pal.yellow("PARCIAL")
            elif status.state == STATE_SKIPPED:
                tag = pal.dim("PULADO")
            elif status.state == STATE_ERROR:
                tag = pal.red("ERRO")
            else:
                tag = status.state
            print(
                f"        -> {tag} ({status.duration_ms}ms, {status.findings_count} achado(s)) — {status.message}",
                flush=True,
            )

    report = run_scan(config, progress_cb=_progress)
    print_report(report, no_color=config.no_color)

    if json_out:
        digest = write_json_report(report, json_out)
        print(f"\nRelatório JSON salvo em : {json_out}")
        print(f"Integridade SHA-256     : {digest}")
    if html_out:
        write_html_report(report, html_out)
        print(f"Dashboard HTML salvo em : {html_out}")

    if auto_interactive:
        try:
            input("\nAuditoria concluída. Pressione ENTER para fechar...")
        except EOFError:
            pass

    if report.overall_verdict in (OVERALL_DETECTED, OVERALL_ANTIFORENSICS):
        return 10  # Código de saída informativo para automação/CI quando há detecção confirmada
    return 0
