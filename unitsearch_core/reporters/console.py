"""Relatório CLI com cores ANSI opcionais, banner de elevação, cobertura e timeline."""

from __future__ import annotations

import sys

from ..models import (
    DOMAIN_CONTEXTUAL,
    DOMAIN_LABELS,
    DOMAIN_ORDER,
    OVERALL_ANTIFORENSICS,
    OVERALL_ATTENTION,
    OVERALL_CLEAN,
    OVERALL_DETECTED,
    OVERALL_SUSPICIOUS,
    STATE_ERROR,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
    ScanReport,
    VERDICT_CONFIRMED,
    VERDICT_CONFIRMED_RECENT,
    VERDICT_PROBABLE,
    VERDICT_RUNNING,
)
from ..win32_api import enable_ansi_console


class AnsiPalette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled and sys.stdout.isatty()
        if self.enabled:
            self.enabled = enable_ansi_console()

    def _c(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, t: str) -> str: return self._c("1", t)
    def dim(self, t: str) -> str: return self._c("2", t)
    def red(self, t: str) -> str: return self._c("1;31", t)
    def yellow(self, t: str) -> str: return self._c("1;33", t)
    def green(self, t: str) -> str: return self._c("1;32", t)
    def cyan(self, t: str) -> str: return self._c("1;36", t)
    def magenta(self, t: str) -> str: return self._c("1;35", t)
    def blue(self, t: str) -> str: return self._c("1;34", t)


def print_banner(pal: AnsiPalette, version: str, profile: str, mode: str, is_admin_flag: bool) -> None:
    line = "=" * 78
    print(pal.cyan(line))
    print(pal.bold(f"  RAWSEARCHER v{version}  —  Auditoria Forense de Emuladores & Trapaças (Windows)"))
    print(pal.cyan(line))
    priv = pal.green("ADMINISTRADOR (cobertura completa)") if is_admin_flag else pal.yellow("USUÁRIO COMUM (cobertura reduzida — use --elevar ou rode como Admin)")
    print(f"  Privilégio : {priv}")
    print(f"  Perfil     : {pal.bold(profile)}   |   Modo: {pal.bold(mode)}")
    print(pal.dim("  Operação estritamente somente leitura — nenhum arquivo/registro é modificado."))
    print(pal.cyan("-" * 78))


def print_report(report: ScanReport, no_color: bool = False, max_items_per_target: int = 12) -> None:
    pal = AnsiPalette(enabled=not no_color)
    sep = "=" * 78
    sub = "-" * 78

    print("\n" + pal.cyan(sep))
    print(pal.bold("  RESUMO EXECUTIVO DA AUDITORIA"))
    print(pal.cyan(sep))

    ov = report.overall_verdict
    if ov == OVERALL_DETECTED:
        ov_colored = pal.red(ov)
    elif ov == OVERALL_ANTIFORENSICS:
        ov_colored = pal.magenta(ov)
    elif ov == OVERALL_SUSPICIOUS:
        ov_colored = pal.yellow(ov)
    elif ov == OVERALL_ATTENTION:
        ov_colored = pal.blue(ov)
    else:
        ov_colored = pal.green(ov)

    host = report.host_info
    cov = report.coverage_summary
    print(f"  Veredito   : {ov_colored}")
    print(f"  Motivo     : {report.overall_reason}")
    print(f"  Máquina    : {host.get('computer_name')} ({host.get('username')})  |  Uptime: {host.get('uptime_human')}")
    print(f"  SO         : {host.get('os')}")
    print(f"  Data Local : {report.generated_at_local}  (UTC: {report.generated_at_utc})")
    print(f"  Duração    : {report.duration_seconds:.2f}s  |  Achados únicos: {report.total_unique_findings} (brutos: {report.total_raw_findings})")
    print(
        f"  Cobertura  : {pal.bold(str(cov['coverage_percent']) + '%')} "
        f"({cov['ok']} OK, {cov['partial_no_admin']} parcial sem Admin, "
        f"{cov['skipped']} pulados, {cov['errors']} erros)"
    )

    if not report.is_admin:
        print(pal.yellow("\n  [!] AVISO: VARREDURA SEM PRIVILÉGIOS DE ADMINISTRADOR — COBERTURA REDUZIDA"))
        restr = cov.get("restricted_artifacts") or []
        if restr:
            for r in restr[:8]:
                print(pal.yellow(f"      • Não verificado / parcial: {r}"))

    # Alertas anti-forense em destaque
    if report.antiforensics_alerts:
        print("\n" + pal.magenta(sub))
        print(pal.magenta(f"  [!] ALERTAS ANTI-FORENSE / INTEGRIDADE ({len(report.antiforensics_alerts)})"))
        print(pal.magenta(sub))
        for af in report.antiforensics_alerts[:15]:
            ts = f"[{af.timestamp_utc}] " if af.timestamp_utc else ""
            print(f"   • {pal.magenta(af.confidence.upper()):<12} {ts}[{af.category}] {af.detail}")

    # Alvos agrupados por domínio
    if not report.targets:
        print(pal.green("\n  Nenhum vestígio encontrado nesta varredura."))
    else:
        for dom in DOMAIN_ORDER:
            dom_targets = [t for t in report.targets if t.domain == dom]
            if not dom_targets:
                continue
            title = DOMAIN_LABELS.get(dom, dom)
            print("\n" + pal.cyan(sub))
            print(pal.bold(f"  {title.upper()} ({len(dom_targets)})"))
            print(pal.cyan(sub))
            for t in dom_targets:
                if t.verdict == VERDICT_RUNNING:
                    v_str = pal.red(t.verdict)
                elif t.verdict in (VERDICT_CONFIRMED_RECENT, VERDICT_CONFIRMED):
                    v_str = pal.red(t.verdict) if dom != "anti_forense" else pal.magenta(t.verdict)
                elif t.verdict == VERDICT_PROBABLE:
                    v_str = pal.yellow(t.verdict)
                else:
                    v_str = pal.dim(t.verdict)
                rec = f" | último={t.latest_timestamp_utc}" if t.latest_timestamp_utc else ""
                srcs = ",".join(t.independent_sources[:5])
                print(
                    f"\n  >> {pal.bold(t.target)}  |  {v_str}  |  "
                    f"score={t.score} (bruto={t.raw_score}) | fontes={len(t.independent_sources)} ({srcs}){rec}"
                )
                shown = t.findings[: (5 if dom == DOMAIN_CONTEXTUAL else max_items_per_target)]
                for it in shown:
                    occ = f" (x{it.occurrences})" if it.occurrences > 1 else ""
                    ts = f"{it.timestamp_utc} " if it.timestamp_utc else ""
                    print(f"     [{it.collector}/{it.category}] ({it.confidence}) {ts}{it.detail}{occ}")
                    if it.sha256:
                        print(pal.dim(f"        sha256={it.sha256}"))
                hidden = len(t.findings) - len(shown)
                if hidden > 0:
                    print(pal.dim(f"     ... (+{hidden} achado(s) adicional(is) — veja o relatório JSON/HTML)"))

    # Diff de Mouse Regedit (Free Fire)
    md = report.mouse_regedit_diff
    if report.profile == "freefire" and md and (md.get("is_suspicious") or md.get("modified_standard")):
        print("\n" + pal.cyan(sub))
        print(pal.bold("  AUDITORIA REGEDIT MOUSE (HKCU\\Control Panel\\Mouse)"))
        print(pal.cyan(sub))
        if md.get("suspicious_ff_keys"):
            print(pal.red(f"   Chaves suspeitas injetadas: {len(md['suspicious_ff_keys'])}"))
            for k in md["suspicious_ff_keys"][:10]:
                print(f"     • {k['name']} = {k['value']}")
        for m in md.get("modified_standard", [])[:10]:
            note = f" — {m['note']}" if m.get("note") else ""
            print(f"     • {m['name']}: padrão={m['default']} -> atual={m['current']}{note}")

    # Top eventos da linha do tempo
    if report.timeline:
        print("\n" + pal.cyan(sub))
        print(pal.bold(f"  LINHA DO TEMPO FORENSE (Top {min(20, len(report.timeline))} de {len(report.timeline)} eventos recentes)"))
        print(pal.cyan(sub))
        for ev in report.timeline[:20]:
            print(f"   {ev.timestamp_utc}  [{ev.recency_bucket:<11}]  {ev.target} ({ev.collector}/{ev.category})")
            print(pal.dim(f"      {ev.detail[:140]}"))

    # Tabela resumida de cobertura dos coletores
    print("\n" + pal.cyan(sub))
    print(pal.bold("  COBERTURA DOS COLETORES"))
    print(pal.cyan(sub))
    for st in report.collector_statuses:
        if st.state == STATE_OK:
            badge = pal.green("OK     ")
        elif st.state == STATE_PARTIAL_NO_ADMIN:
            badge = pal.yellow("PARCIAL")
        elif st.state == STATE_SKIPPED:
            badge = pal.dim("PULADO ")
        elif st.state == STATE_ERROR:
            badge = pal.red("ERRO   ")
        else:
            badge = st.state
        print(f"   [{badge}] {st.name:<20} {st.duration_ms:>6}ms  achados={st.findings_count:<4}  {st.message}")

    print("\n" + pal.dim(f"  Integridade SHA-256 do payload: {report.payload_sha256}"))
    print(pal.cyan(sep))
