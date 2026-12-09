"""Relatório HTML standalone 100% offline com filtros, timeline e proteção estrita contra XSS."""

from __future__ import annotations

import html
import json

from ..models import DOMAIN_LABELS, ScanReport


def _safe_json_for_script(obj: object) -> str:
    """Serializa JSON de forma segura para embutir em <script type="application/json">."""
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html_report(report: ScanReport) -> str:
    """Gera o HTML completo do dashboard forense offline."""
    data_dict = report.to_dict()
    data_dict["domain_labels"] = DOMAIN_LABELS
    json_blob = _safe_json_for_script(data_dict)
    title = html.escape(
        f"RAWSearcher v{report.app_version} — {report.host_info.get('computer_name', 'Host')} ({report.overall_verdict})",
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --surface: #121826;
    --surface2: #182132;
    --border: #263248;
    --text: #e6edf7;
    --muted: #8fa1bc;
    --red: #ff5c6c;
    --orange: #ff9f43;
    --yellow: #f7c948;
    --green: #38d39f;
    --cyan: #4fc3f7;
    --purple: #c084fc;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    font-family: var(--sans); line-height: 1.45;
  }}
  .wrap {{ max-width: 1380px; margin: 0 auto; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: .02em; }}
  .subtitle {{ color: var(--muted); font-size: .88rem; margin-top: 4px; font-family: var(--mono); }}
  .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  button, select, input {{
    background: var(--surface2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 11px; font-size: .86rem; font-family: inherit;
  }}
  button {{ cursor: pointer; font-weight: 600; }}
  button:hover {{ border-color: var(--cyan); }}
  .banner-warn {{
    margin-top: 16px; padding: 12px 16px; border-radius: 8px;
    background: rgba(247,201,72,.12); border: 1px solid rgba(247,201,72,.45); color: #fde68a;
  }}
  .banner-af {{
    margin-top: 12px; padding: 12px 16px; border-radius: 8px;
    background: rgba(192,132,252,.12); border: 1px solid rgba(192,132,252,.5); color: #e9d5ff;
  }}
  .cards {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px; margin: 18px 0;
  }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px;
  }}
  .card-label {{ color: var(--muted); font-size: .75rem; text-transform: uppercase; letter-spacing: .06em; }}
  .card-val {{ font-size: 1.25rem; font-weight: 700; margin-top: 6px; word-break: break-word; }}
  .card-sub {{ color: var(--muted); font-size: .8rem; margin-top: 4px; font-family: var(--mono); }}
  .verdict-red {{ color: var(--red); }}
  .verdict-purple {{ color: var(--purple); }}
  .verdict-yellow {{ color: var(--yellow); }}
  .verdict-cyan {{ color: var(--cyan); }}
  .verdict-green {{ color: var(--green); }}
  .tabs {{
    display: flex; gap: 8px; border-bottom: 1px solid var(--border); margin: 20px 0 16px;
    flex-wrap: wrap;
  }}
  .tab-btn {{
    background: transparent; border: none; border-bottom: 2px solid transparent;
    border-radius: 0; padding: 10px 14px; color: var(--muted);
  }}
  .tab-btn.active {{ color: var(--cyan); border-bottom-color: var(--cyan); }}
  .tab-panel {{ display: none; }}
  .tab-panel.active {{ display: block; }}
  .filters {{
    display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px;
    background: var(--surface); padding: 12px; border-radius: 8px; border: 1px solid var(--border);
  }}
  .filters input {{ flex: 1 1 240px; }}
  .target-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    margin-bottom: 14px; overflow: hidden;
  }}
  .target-head {{
    padding: 12px 16px; background: var(--surface2); display: flex; flex-wrap: wrap;
    justify-content: space-between; align-items: center; gap: 10px; cursor: pointer;
  }}
  .target-title {{ font-weight: 700; font-size: 1rem; }}
  .badges {{ display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }}
  .badge {{
    font-size: .74rem; padding: 3px 8px; border-radius: 999px; font-weight: 600;
    border: 1px solid var(--border); background: #0f1623; font-family: var(--mono);
  }}
  .b-red {{ background: rgba(255,92,108,.18); color: #ffb3ba; border-color: rgba(255,92,108,.5); }}
  .b-purple {{ background: rgba(192,132,252,.18); color: #e9d5ff; border-color: rgba(192,132,252,.5); }}
  .b-yellow {{ background: rgba(247,201,72,.16); color: #fde68a; border-color: rgba(247,201,72,.45); }}
  .b-green {{ background: rgba(56,211,159,.15); color: #a7f3d0; border-color: rgba(56,211,159,.45); }}
  .b-cyan {{ background: rgba(79,195,247,.15); color: #bae6fd; border-color: rgba(79,195,247,.45); }}
  .b-muted {{ color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; font-size: .84rem; }}
  th, td {{ text-align: left; padding: 8px 12px; border-top: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; background: rgba(255,255,255,.02); }}
  .mono {{ font-family: var(--mono); font-size: .8rem; word-break: break-all; }}
  .empty {{ padding: 28px; text-align: center; color: var(--muted); background: var(--surface); border-radius: 8px; border: 1px solid var(--border); }}
  footer {{ margin-top: 28px; padding-top: 14px; border-top: 1px solid var(--border); color: var(--muted); font-size: .78rem; font-family: var(--mono); }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 8px; }}
    .actions, .filters, .tabs {{ display: none !important; }}
    .tab-panel {{ display: block !important; }}
    .card, .target-card {{ border-color: #ccc; background: #fff; }}
    .target-head {{ background: #f3f4f6; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1 id="hdr-title">RAWSearcher — Relatório Forense</h1>
      <div class="subtitle" id="hdr-meta"></div>
    </div>
    <div class="actions">
      <button id="btn-export">Baixar JSON</button>
      <button id="btn-print">Imprimir / PDF</button>
    </div>
  </header>

  <div id="banners"></div>
  <section class="cards" id="summary-cards"></section>

  <nav class="tabs">
    <button class="tab-btn active" data-tab="targets">Alvos &amp; Evidências</button>
    <button class="tab-btn" data-tab="timeline">Linha do Tempo</button>
    <button class="tab-btn" data-tab="coverage">Cobertura dos Coletores</button>
    <button class="tab-btn" data-tab="internals">Emuladores Internos &amp; Regedit Mouse</button>
  </nav>

  <section id="tab-targets" class="tab-panel active">
    <div class="filters">
      <input id="f-search" type="search" placeholder="Buscar alvo, caminho, processo, hash SHA-256, detalhe...">
      <select id="f-domain"><option value="">Todos os domínios</option></select>
      <select id="f-conf">
        <option value="">Todas as confianças</option>
        <option value="definitiva">Definitiva</option>
        <option value="alta">Alta</option>
        <option value="media">Média</option>
        <option value="baixa">Baixa</option>
        <option value="info">Info</option>
      </select>
      <select id="f-recency">
        <option value="">Qualquer data</option>
        <option value="ativo_agora">Ativo agora</option>
        <option value="hoje_24h">Últimas 24h</option>
        <option value="7_dias">Últimos 7 dias</option>
        <option value="30_dias">Últimos 30 dias</option>
      </select>
      <select id="f-collector"><option value="">Todos os coletores</option></select>
    </div>
    <div id="targets-container"></div>
  </section>

  <section id="tab-timeline" class="tab-panel">
    <div id="timeline-container"></div>
  </section>

  <section id="tab-coverage" class="tab-panel">
    <div id="coverage-container"></div>
  </section>

  <section id="tab-internals" class="tab-panel">
    <div id="internals-container"></div>
  </section>

  <footer id="footer-hash"></footer>
</div>

<script id="unitsearch-data" type="application/json">{json_blob}</script>
<script>
(function() {{
  "use strict";
  const REPORT = JSON.parse(document.getElementById("unitsearch-data").textContent);

  function el(tag, attrs, text) {{
    const node = document.createElement(tag);
    if (attrs) {{
      for (const [k, v] of Object.entries(attrs)) {{
        if (k === "class") node.className = v;
        else node.setAttribute(k, String(v));
      }}
    }}
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function verdictClass(v) {{
    if (!v) return "verdict-cyan";
    if (v.includes("DETECTADO") || v.includes("EXECUÇÃO") || v.includes("CONFIRMADO")) return "verdict-red";
    if (v.includes("ANTI-FORENSE")) return "verdict-purple";
    if (v.includes("SUSPEITO") || v.includes("PROVÁVEIS")) return "verdict-yellow";
    if (v.includes("LIMPO")) return "verdict-green";
    return "verdict-cyan";
  }}

  function badgeClass(v) {{
    if (!v) return "b-muted";
    const u = String(v).toUpperCase();
    if (u.includes("EXECUÇÃO") || u.includes("CONFIRMADO") || u === "DEFINITIVA" || u === "ERRO") return "b-red";
    if (u.includes("ANTI_FORENSE") || u.includes("ANTI-FORENSE")) return "b-purple";
    if (u.includes("PROVÁVEIS") || u === "ALTA" || u === "PARCIAL_SEM_ADMIN" || u === "HOJE_24H") return "b-yellow";
    if (u === "OK" || u === "ATIVO_AGORA") return "b-green";
    if (u === "MEDIA" || u === "7_DIAS") return "b-cyan";
    return "b-muted";
  }}

  // Cabeçalho
  const h = REPORT.host_info || {{}};
  document.getElementById("hdr-title").textContent =
    "RAWSearcher v" + REPORT.app_version + " — " + (h.computer_name || "Windows");
  document.getElementById("hdr-meta").textContent =
    "Usuário: " + (h.username || "?") +
    " | Perfil: " + REPORT.profile +
    " | Modo: " + REPORT.mode +
    " | Local: " + REPORT.generated_at_local +
    " | Duração: " + REPORT.duration_seconds + "s";

  // Banners
  const banners = document.getElementById("banners");
  if (!REPORT.is_admin) {{
    const b = el("div", {{class: "banner-warn"}});
    b.appendChild(el("strong", null, "AVISO: Varredura executada SEM privilégios de Administrador — cobertura reduzida. "));
    const restr = (REPORT.coverage_summary && REPORT.coverage_summary.restricted_artifacts) || [];
    b.appendChild(el("span", null, "Artefatos restritos/parciais: " + (restr.join("; ") || "Prefetch, BAM/DAM, Security EventLog, USN Journal, Amcache.")));
    banners.appendChild(b);
  }}
  if (REPORT.antiforensics_alerts && REPORT.antiforensics_alerts.length > 0) {{
    const b = el("div", {{class: "banner-af"}});
    b.appendChild(el("strong", null, "ALERTA ANTI-FORENSE (" + REPORT.antiforensics_alerts.length + "): "));
    const sample = REPORT.antiforensics_alerts.slice(0, 3).map(x => x.detail).join(" | ");
    b.appendChild(el("span", null, sample));
    banners.appendChild(b);
  }}

  // Cards de resumo
  const cov = REPORT.coverage_summary || {{}};
  const cardsData = [
    ["Veredito Geral", REPORT.overall_verdict, REPORT.overall_reason, verdictClass(REPORT.overall_verdict)],
    ["Cobertura Forense", (cov.coverage_percent || 0) + "%",
      (cov.ok || 0) + " OK · " + (cov.partial_no_admin || 0) + " parcial · " + (cov.skipped || 0) + " pulados · " + (cov.errors || 0) + " erros",
      REPORT.is_admin ? "verdict-green" : "verdict-yellow"],
    ["Privilégio / Uptime", REPORT.is_admin ? "ADMINISTRADOR" : "USUÁRIO COMUM",
      "Uptime: " + (h.uptime_human || "?") + " | " + (h.os || ""), REPORT.is_admin ? "verdict-green" : "verdict-yellow"],
    ["Achados & Alvos", (REPORT.targets ? REPORT.targets.length : 0) + " alvo(s)",
      REPORT.total_unique_findings + " achados únicos (" + REPORT.total_raw_findings + " brutos) · " +
      (REPORT.antiforensics_alerts ? REPORT.antiforensics_alerts.length : 0) + " anti-forense", "verdict-cyan"],
  ];
  const cardsEl = document.getElementById("summary-cards");
  for (const [lbl, val, sub, cls] of cardsData) {{
    const c = el("div", {{class: "card"}});
    c.appendChild(el("div", {{class: "card-label"}}, lbl));
    c.appendChild(el("div", {{class: "card-val " + cls}}, val));
    c.appendChild(el("div", {{class: "card-sub"}}, sub));
    cardsEl.appendChild(c);
  }}

  // Popula selects de filtro
  const fDomain = document.getElementById("f-domain");
  const dLabels = REPORT.domain_labels || {{}};
  const doms = [...new Set((REPORT.targets || []).map(t => t.domain))];
  for (const d of doms) {{
    fDomain.appendChild(el("option", {{value: d}}, dLabels[d] || d));
  }}
  const fCol = document.getElementById("f-collector");
  const cols = [...new Set((REPORT.targets || []).flatMap(t => (t.findings || []).map(f => f.collector)))].sort();
  for (const c of cols) {{
    fCol.appendChild(el("option", {{value: c}}, c));
  }}

  function recencyMatches(bucket, wanted) {{
    if (!wanted) return true;
    if (wanted === "ativo_agora") return bucket === "ativo_agora";
    if (wanted === "hoje_24h") return bucket === "ativo_agora" || bucket === "hoje_24h";
    if (wanted === "7_dias") return ["ativo_agora", "hoje_24h", "7_dias"].includes(bucket);
    if (wanted === "30_dias") return ["ativo_agora", "hoje_24h", "7_dias", "30_dias"].includes(bucket);
    return true;
  }}

  function renderTargets() {{
    const q = (document.getElementById("f-search").value || "").trim().toLowerCase();
    const dom = fDomain.value;
    const conf = document.getElementById("f-conf").value;
    const rec = document.getElementById("f-recency").value;
    const col = fCol.value;

    const wrap = document.getElementById("targets-container");
    wrap.textContent = "";
    let shown = 0;

    for (const t of (REPORT.targets || [])) {{
      if (dom && t.domain !== dom) continue;
      const filteredFindings = (t.findings || []).filter(f => {{
        if (conf && f.confidence !== conf) return false;
        if (col && f.collector !== col) return false;
        if (rec && !recencyMatches(f.recency_bucket, rec)) return false;
        if (q) {{
          const hay = (t.target + " " + f.collector + " " + f.category + " " + f.detail + " " + (f.path || "") + " " + (f.sha256 || "")).toLowerCase();
          if (!hay.includes(q)) return false;
        }}
        return true;
      }});
      if (filteredFindings.length === 0) continue;
      shown++;

      const card = el("div", {{class: "target-card"}});
      const head = el("div", {{class: "target-head"}});
      head.appendChild(el("div", {{class: "target-title"}}, t.target));

      const badges = el("div", {{class: "badges"}});
      badges.appendChild(el("span", {{class: "badge " + badgeClass(t.verdict)}}, t.verdict));
      badges.appendChild(el("span", {{class: "badge " + badgeClass(t.domain)}}, dLabels[t.domain] || t.domain));
      badges.appendChild(el("span", {{class: "badge b-muted"}}, "score " + t.score + " (" + t.independent_sources.length + " fonte(s))"));
      if (t.latest_timestamp_utc) {{
        badges.appendChild(el("span", {{class: "badge " + badgeClass(t.recency_bucket)}}, t.latest_timestamp_utc));
      }}
      head.appendChild(badges);
      card.appendChild(head);

      const tbl = el("table");
      const thead = el("thead");
      const hr = el("tr");
      for (const htxt of ["Coletor / Categoria", "Confiança", "Data UTC", "Detalhe / Evidência"]) {{
        hr.appendChild(el("th", null, htxt));
      }}
      thead.appendChild(hr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      for (const f of filteredFindings) {{
        const tr = el("tr");
        tr.appendChild(el("td", {{class: "mono"}}, f.collector + " / " + f.category));
        const tdC = el("td");
        tdC.appendChild(el("span", {{class: "badge " + badgeClass(f.confidence)}}, f.confidence));
        tr.appendChild(tdC);
        tr.appendChild(el("td", {{class: "mono"}}, f.timestamp_utc || (f.active_now ? "AGORA" : "-")));
        const tdD = el("td");
        tdD.appendChild(el("div", null, f.detail + (f.occurrences > 1 ? " (x" + f.occurrences + ")" : "")));
        if (f.sha256) {{
          tdD.appendChild(el("div", {{class: "mono", style: "color:var(--muted);margin-top:3px"}}, "SHA-256: " + f.sha256));
        }}
        if (f.pe_info && Object.keys(f.pe_info).length > 0) {{
          const peStr = Object.entries(f.pe_info).map(([k, v]) => k + "=" + v).join(" | ");
          tdD.appendChild(el("div", {{class: "mono", style: "color:var(--cyan);margin-top:3px"}}, "PE: " + peStr));
        }}
        if (f.signer && f.signer.status) {{
          tdD.appendChild(el("div", {{class: "mono", style: "color:var(--muted);margin-top:2px"}},
            "Assinatura: " + f.signer.status + (f.signer.subject ? " (" + f.signer.subject + ")" : "")));
        }}
        tr.appendChild(tdD);
        tbody.appendChild(tr);
      }}
      tbl.appendChild(tbody);
      card.appendChild(tbl);
      wrap.appendChild(card);
    }}

    if (shown === 0) {{
      wrap.appendChild(el("div", {{class: "empty"}}, "Nenhum achado corresponde aos filtros selecionados."));
    }}
  }}

  // Timeline
  function renderTimeline() {{
    const wrap = document.getElementById("timeline-container");
    wrap.textContent = "";
    const list = REPORT.timeline || [];
    if (list.length === 0) {{
      wrap.appendChild(el("div", {{class: "empty"}}, "Nenhum evento com timestamp disponível."));
      return;
    }}
    const card = el("div", {{class: "target-card"}});
    const tbl = el("table");
    const hr = el("tr");
    for (const htxt of ["Data UTC", "Recência", "Alvo", "Coletor", "Detalhe"]) {{
      hr.appendChild(el("th", null, htxt));
    }}
    const thead = el("thead"); thead.appendChild(hr); tbl.appendChild(thead);
    const tbody = el("tbody");
    for (const ev of list) {{
      const tr = el("tr");
      tr.appendChild(el("td", {{class: "mono"}}, ev.timestamp_utc));
      const tdR = el("td"); tdR.appendChild(el("span", {{class: "badge " + badgeClass(ev.recency_bucket)}}, ev.recency_bucket));
      tr.appendChild(tdR);
      tr.appendChild(el("td", null, ev.target));
      tr.appendChild(el("td", {{class: "mono"}}, ev.collector + "/" + ev.category));
      tr.appendChild(el("td", null, ev.detail));
      tbody.appendChild(tr);
    }}
    tbl.appendChild(tbody);
    card.appendChild(tbl);
    wrap.appendChild(card);
  }}

  // Cobertura
  function renderCoverage() {{
    const wrap = document.getElementById("coverage-container");
    wrap.textContent = "";
    const card = el("div", {{class: "target-card"}});
    const tbl = el("table");
    const hr = el("tr");
    for (const htxt of ["Coletor", "Estado", "Duração", "Itens", "Achados", "Detalhes / Restrições"]) {{
      hr.appendChild(el("th", null, htxt));
    }}
    const thead = el("thead"); thead.appendChild(hr); tbl.appendChild(thead);
    const tbody = el("tbody");
    for (const st of (REPORT.collector_statuses || [])) {{
      const tr = el("tr");
      tr.appendChild(el("td", {{class: "mono"}}, st.name + " — " + st.label));
      const tdS = el("td"); tdS.appendChild(el("span", {{class: "badge " + badgeClass(st.state)}}, st.state));
      tr.appendChild(tdS);
      tr.appendChild(el("td", {{class: "mono"}}, st.duration_ms + " ms"));
      tr.appendChild(el("td", {{class: "mono"}}, st.items_checked));
      tr.appendChild(el("td", {{class: "mono"}}, st.findings_count));
      const msg = st.message + (st.restricted_items && st.restricted_items.length ? " | Restrito: " + st.restricted_items.join(", ") : "");
      tr.appendChild(el("td", null, msg));
      tbody.appendChild(tr);
    }}
    tbl.appendChild(tbody);
    card.appendChild(tbl);
    wrap.appendChild(card);
  }}

  // Internals & Regedit Mouse
  function renderInternals() {{
    const wrap = document.getElementById("internals-container");
    wrap.textContent = "";

    const md = REPORT.mouse_regedit_diff || {{}};
    const cMouse = el("div", {{class: "target-card"}});
    const hMouse = el("div", {{class: "target-head"}});
    hMouse.appendChild(el("div", {{class: "target-title"}}, "Auditoria HKCU\\\\Control Panel\\\\Mouse & TouchPrediction"));
    hMouse.appendChild(el("span", {{class: "badge " + (md.is_suspicious ? "b-red" : "b-green")}},
      md.is_suspicious ? "MODIFICAÇÃO SUSPEITA" : "DENTRO DO ESPERADO"));
    cMouse.appendChild(hMouse);
    const preM = el("pre", {{class: "mono", style: "padding:14px;margin:0;white-space:pre-wrap;color:var(--text)"}},
      JSON.stringify(md, null, 2));
    cMouse.appendChild(preM);
    wrap.appendChild(cMouse);

    const cInt = el("div", {{class: "target-card"}});
    const hInt = el("div", {{class: "target-head"}});
    hInt.appendChild(el("div", {{class: "target-title"}}, "Configs Internas, Macros de Emuladores & Dispositivos ADB"));
    cInt.appendChild(hInt);
    const preI = el("pre", {{class: "mono", style: "padding:14px;margin:0;white-space:pre-wrap;color:var(--text)"}},
      JSON.stringify(REPORT.internals_summary || {{}}, null, 2));
    cInt.appendChild(preI);
    wrap.appendChild(cInt);

    if (REPORT.memory_summary && REPORT.memory_summary.system_ram) {{
      const cMem = el("div", {{class: "target-card"}});
      const hMem = el("div", {{class: "target-head"}});
      hMem.appendChild(el("div", {{class: "target-title"}}, "Resumo de Memória RAM (Motor Rust)"));
      const sr = REPORT.memory_summary.system_ram;
      const gb = v => (Number(v || 0) / 1073741824).toFixed(2) + " GB";
      hMem.appendChild(el("span", {{class: "badge b-cyan"}},
        sr.memory_load_pct + "% em uso (" + gb(sr.used_phys_bytes) + " / " + gb(sr.total_phys_bytes) + ")"));
      cMem.appendChild(hMem);
      const preMem = el("pre", {{class: "mono", style: "padding:14px;margin:0;white-space:pre-wrap;color:var(--text)"}},
        JSON.stringify({{system_ram: sr, stats: REPORT.memory_summary.stats, top_processes: (REPORT.memory_summary.top_processes || []).slice(0, 15)}}, null, 2));
      cMem.appendChild(preMem);
      wrap.appendChild(cMem);
    }}
  }}

  // Tabs
  for (const btn of document.querySelectorAll(".tab-btn")) {{
    btn.addEventListener("click", () => {{
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    }});
  }}

  for (const id of ["f-search", "f-domain", "f-conf", "f-recency", "f-collector"]) {{
    document.getElementById(id).addEventListener("input", renderTargets);
    document.getElementById(id).addEventListener("change", renderTargets);
  }}

  document.getElementById("btn-print").addEventListener("click", () => window.print());
  document.getElementById("btn-export").addEventListener("click", () => {{
    const blob = new Blob([JSON.stringify(REPORT, null, 2)], {{type: "application/json"}});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "rawsearcher_" + (h.computer_name || "host") + ".json";
    a.click();
    URL.revokeObjectURL(a.href);
  }});

  document.getElementById("footer-hash").textContent =
    "Integridade SHA-256 do payload: " + (REPORT.payload_sha256 || "-") +
    " | Verificação via CLI: py -3 rawsearcher.py --verificar-json relatorio.json";

  renderTargets();
  renderTimeline();
  renderCoverage();
  renderInternals();
}})();
</script>
</body>
</html>
"""


def write_html_report(report: ScanReport, path: str) -> None:
    content = render_html_report(report)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
