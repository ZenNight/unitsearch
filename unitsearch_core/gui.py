"""Interface gráfica desktop (tkinter/ttk, Tk 8.6/9.0, HiDPI, zero dependências).

Colabora diretamente com os 18 coletores do UnitSearch e com o scanner de
memória RAM em Rust (unitsearch_memscan.exe), exibindo progresso em tempo real.
"""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import tempfile
import threading
import webbrowser
from datetime import datetime
from typing import Any, Optional

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .collectors.memory_rust import find_memscan_binary, run_rust_memscan
from .engine import run_scan
from .models import (
    DOMAIN_LABELS,
    OVERALL_ANTIFORENSICS,
    OVERALL_ATTENTION,
    OVERALL_CLEAN,
    OVERALL_DETECTED,
    OVERALL_SUSPICIOUS,
    ScanConfig,
    ScanReport,
)
from .reporters.html_reporter import write_html_report
from .reporters.json_reporter import verify_json_report, write_json_report
from .win32_api import is_admin, relaunch_elevated

# Paleta escura (alinhada ao dashboard HTML offline)
BG = "#0b0f17"
SURFACE = "#121826"
SURFACE2 = "#182132"
BORDER = "#263248"
FG = "#e6edf7"
MUTED = "#8fa1bc"
RED = "#ff5c6c"
PURPLE = "#c084fc"
YELLOW = "#f7c948"
GREEN = "#38d39f"
CYAN = "#4fc3f7"
ACCENT = "#2563eb"


def _enable_hidpi() -> None:
    if os.name != "nt":
        return
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


def _fmt_gb(num_bytes: Any) -> str:
    return f"{float(num_bytes or 0) / (1024 ** 3):.2f} GB"


def _fmt_mb(num_bytes: Any) -> str:
    return f"{float(num_bytes or 0) / (1024 ** 2):.1f} MB"


def _verdict_color(v: str) -> str:
    if not v:
        return CYAN
    if "DETECTADO" in v or "EXECUÇÃO" in v or "CONFIRMADO" in v:
        return RED
    if "ANTI-FORENSE" in v:
        return PURPLE
    if "SUSPEITO" in v or "PROVÁVEIS" in v:
        return YELLOW
    if "LIMPO" in v:
        return GREEN
    return CYAN


def _enable_dark_titlebar(root: tk.Tk) -> None:
    if os.name != "nt":
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
        val = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


class UnitSearchApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"RAWSearcher v{__version__} — Auditoria Forense & Memória RAM (Rust)")
        self.root.geometry("1460x860")
        self.root.minsize(1040, 660)
        self.root.configure(bg=BG)
        _enable_dark_titlebar(self.root)

        self.admin = is_admin()
        self.rust_bin = find_memscan_binary()
        self.report: Optional[ScanReport] = None
        self.mem_data: Optional[dict[str, Any]] = None
        self.busy = False
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._finding_rows: dict[str, dict[str, Any]] = {}

        # Variáveis de controle
        self.var_profile = tk.StringVar(value="freefire")
        self.var_total = tk.BooleanVar(value=False)
        self.var_mem = tk.BooleanVar(value=True)
        self.var_mem_deep = tk.BooleanVar(value=False)
        self.var_usn = tk.BooleanVar(value=False)
        self.var_browsers = tk.BooleanVar(value=False)
        self.var_amcache = tk.BooleanVar(value=False)
        self.var_disk = tk.BooleanVar(value=False)
        self.var_days = tk.StringVar(value="30")

        self.var_search = tk.StringVar()
        self.var_domain = tk.StringVar(value="Todos")
        self.var_conf = tk.StringVar(value="Todas")
        self.var_status = tk.StringVar(value="Pronto. Operação 100% somente leitura.")

        self._setup_styles()
        self._build_ui()
        self.root.after(80, self._poll_events)

    def _setup_styles(self) -> None:
        st = ttk.Style(self.root)
        st.theme_use("clam")
        st.configure(".", background=BG, foreground=FG, fieldbackground=SURFACE2, font=("Segoe UI", 9))
        st.configure("TFrame", background=BG)
        st.configure("Card.TFrame", background=SURFACE, relief="flat")
        st.configure("Bar.TFrame", background=SURFACE2)
        st.configure("TLabel", background=BG, foreground=FG)
        st.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 8))
        st.configure("CardTitle.TLabel", background=SURFACE, foreground=MUTED, font=("Segoe UI", 8, "bold"))
        st.configure("CardVal.TLabel", background=SURFACE, foreground=FG, font=("Segoe UI", 12, "bold"))
        st.configure("CardSub.TLabel", background=SURFACE, foreground=MUTED, font=("Consolas", 8))
        st.configure("TCheckbutton", background=SURFACE, foreground=FG, font=("Segoe UI", 8))
        st.map("TCheckbutton", background=[("active", SURFACE)])
        st.configure("TButton", background=SURFACE2, foreground=FG, bordercolor=BORDER, padding=(10, 6))
        st.map("TButton", background=[("active", "#233047"), ("disabled", SURFACE)])
        st.configure("Primary.TButton", background=ACCENT, foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(14, 7))
        st.map("Primary.TButton", background=[("active", "#1d4ed8"), ("disabled", "#1e3a5f")])
        st.configure("Rust.TButton", background="#b45309", foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(12, 7))
        st.map("Rust.TButton", background=[("active", "#92400e"), ("disabled", "#5c3415")])
        st.configure("TCombobox", fieldbackground=SURFACE2, background=SURFACE2, foreground=FG, arrowcolor=CYAN, selectbackground=SURFACE2, selectforeground=FG)
        st.map(
            "TCombobox",
            fieldbackground=[("readonly", SURFACE2), ("focus", SURFACE2)],
            background=[("readonly", SURFACE2)],
            foreground=[("readonly", FG), ("focus", FG)],
            selectbackground=[("readonly", SURFACE2)],
            selectforeground=[("readonly", FG)],
        )
        st.configure("TEntry", fieldbackground=SURFACE2, foreground=FG, insertcolor=FG)
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=SURFACE, foreground=MUTED, padding=(14, 8), font=("Segoe UI", 9, "bold"))
        st.map("TNotebook.Tab", background=[("selected", SURFACE2)], foreground=[("selected", CYAN)])
        st.configure("Treeview", background=SURFACE, foreground=FG, fieldbackground=SURFACE, rowheight=24, bordercolor=BORDER)
        st.configure("Treeview.Heading", background=SURFACE2, foreground=CYAN, font=("Segoe UI", 8, "bold"))
        st.map("Treeview", background=[("selected", "#1e3a5f")], foreground=[("selected", "#ffffff")])
        st.configure("Horizontal.TProgressbar", troughcolor=SURFACE, background=CYAN, bordercolor=BORDER)

    def _build_ui(self) -> None:
        # 1. Cabeçalho
        hdr = tk.Frame(self.root, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        hdr.pack(fill="x", padx=14, pady=(12, 8))

        left = tk.Frame(hdr, bg=SURFACE)
        left.pack(side="left", padx=14, pady=10)
        tk.Label(left, text=f"RAWSEARCHER v{__version__}", bg=SURFACE, fg=FG, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        py_ver = f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        tk.Label(
            left,
            text=f"Auditoria Forense Windows + Scanner Amplo de Memória em Rust  ·  {py_ver}",
            bg=SURFACE, fg=MUTED, font=("Consolas", 8),
        ).pack(anchor="w")

        right = tk.Frame(hdr, bg=SURFACE)
        right.pack(side="right", padx=14, pady=10)

        rust_txt = "RUST MEMSCAN: OK" if self.rust_bin else "RUST MEMSCAN: NÃO COMPILADO"
        rust_fg = GREEN if self.rust_bin else YELLOW
        tk.Label(right, text=rust_txt, bg=SURFACE2, fg=rust_fg, font=("Consolas", 8, "bold"), padx=8, pady=4).pack(side="left", padx=4)

        adm_txt = "ADMINISTRADOR" if self.admin else "USUÁRIO COMUM"
        adm_fg = GREEN if self.admin else YELLOW
        tk.Label(right, text=adm_txt, bg=SURFACE2, fg=adm_fg, font=("Consolas", 8, "bold"), padx=8, pady=4).pack(side="left", padx=4)

        if not self.admin:
            ttk.Button(right, text="Elevar (Admin)", command=self._on_elevate).pack(side="left", padx=(6, 0))

        # 2. Painel de Opções e Ações
        ctrl = tk.Frame(self.root, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        ctrl.pack(fill="x", padx=14, pady=(0, 8))

        opts = tk.Frame(ctrl, bg=SURFACE)
        opts.pack(fill="x", padx=12, pady=(8, 4))
        tk.Label(opts, text="Perfil:", bg=SURFACE, fg=MUTED).pack(side="left", padx=(0, 4))
        ttk.Combobox(opts, textvariable=self.var_profile, values=("freefire", "generico"), width=10, state="readonly").pack(side="left", padx=(0, 12))

        ttk.Checkbutton(opts, text="Forense Total", variable=self.var_total, command=self._on_toggle_total).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="Memória RAM (Rust)", variable=self.var_mem).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="Memória Profunda", variable=self.var_mem_deep).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="USN Journal", variable=self.var_usn).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="Navegadores", variable=self.var_browsers).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="Amcache (VSS)", variable=self.var_amcache).pack(side="left", padx=3)
        ttk.Checkbutton(opts, text="Disco Inteiro", variable=self.var_disk).pack(side="left", padx=3)

        tk.Label(opts, text="Dias:", bg=SURFACE, fg=MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(8, 3))
        ttk.Entry(opts, textvariable=self.var_days, width=4).pack(side="left")

        btns = tk.Frame(ctrl, bg=SURFACE)
        btns.pack(fill="x", padx=12, pady=(4, 9))
        self.btn_scan = ttk.Button(btns, text="▶ Iniciar Varredura Completa", style="Primary.TButton", command=self._on_start_full)
        self.btn_scan.pack(side="left", padx=(0, 8))
        self.btn_mem = ttk.Button(btns, text="⚡ Só Memória RAM (Rust)", style="Rust.TButton", command=self._on_start_mem_only)
        self.btn_mem.pack(side="left", padx=(0, 12))
        self.btn_open_html = ttk.Button(btns, text="Abrir Dashboard HTML", command=self._on_open_html, state="disabled")
        self.btn_open_html.pack(side="left", padx=4)
        self.btn_save_html = ttk.Button(btns, text="Salvar HTML...", command=self._on_save_html, state="disabled")
        self.btn_save_html.pack(side="left", padx=4)
        self.btn_save_json = ttk.Button(btns, text="Salvar JSON...", command=self._on_save_json, state="disabled")
        self.btn_save_json.pack(side="left", padx=4)
        ttk.Button(btns, text="Verificar JSON (SHA-256)...", command=self._on_verify_json).pack(side="right")

        # 3. Cards de resumo
        cards = tk.Frame(self.root, bg=BG)
        cards.pack(fill="x", padx=14, pady=(0, 8))
        for i in range(4):
            cards.columnconfigure(i, weight=1, uniform="card")

        self.card_verdict = self._make_card(cards, 0, "VEREDITO GERAL", "AGUARDANDO", "Execute uma varredura")
        self.card_cov = self._make_card(cards, 1, "COBERTURA FORENSE", "—", "18 coletores disponíveis")
        self.card_ram = self._make_card(cards, 2, "MEMÓRIA RAM (RUST)", "—", "Clique em 'Só Memória' ou 'Varredura'")
        self.card_counts = self._make_card(cards, 3, "ACHADOS & ANTI-FORENSE", "0 alvo(s)", "0 únicos · 0 anti-forense")

        # 4. Barra de progresso
        prog_row = tk.Frame(self.root, bg=BG)
        prog_row.pack(fill="x", padx=14, pady=(0, 8))
        self.progress = ttk.Progressbar(prog_row, mode="determinate", maximum=100)
        self.progress.pack(fill="x")
        tk.Label(prog_row, textvariable=self.var_status, bg=BG, fg=MUTED, font=("Consolas", 8), anchor="w").pack(fill="x", pady=(3, 0))

        # 5. Abas
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(0, 12))

        self._build_tab_findings()
        self._build_tab_memory()
        self._build_tab_timeline()
        self._build_tab_coverage()

    def _make_card(self, parent: tk.Widget, col: int, title: str, val: str, sub: str) -> tuple[tk.Label, tk.Label]:
        f = tk.Frame(parent, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        pad_l = 0 if col == 0 else 6
        pad_r = 0 if col == 3 else 6
        f.grid(row=0, column=col, sticky="nsew", padx=(pad_l, pad_r))
        tk.Label(f, text=title, bg=SURFACE, fg=MUTED, font=("Segoe UI", 7, "bold")).pack(anchor="w", padx=12, pady=(8, 2))
        lv = tk.Label(f, text=val, bg=SURFACE, fg=CYAN, font=("Segoe UI", 9, "bold"), anchor="w")
        lv.pack(fill="x", padx=12)
        ls = tk.Label(f, text=sub, bg=SURFACE, fg=MUTED, font=("Consolas", 8), anchor="w")
        ls.pack(fill="x", padx=12, pady=(2, 8))
        return lv, ls

    def _build_tab_findings(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Alvos & Evidências")

        flt = tk.Frame(tab, bg=SURFACE, pady=6, padx=8)
        flt.pack(fill="x", pady=(6, 4))
        tk.Label(flt, text="Buscar:", bg=SURFACE, fg=MUTED).pack(side="left", padx=(0, 4))
        ent = ttk.Entry(flt, textvariable=self.var_search, width=38)
        ent.pack(side="left", padx=(0, 10))
        ent.bind("<KeyRelease>", lambda _e: self._refresh_findings_table())

        tk.Label(flt, text="Domínio:", bg=SURFACE, fg=MUTED).pack(side="left", padx=(0, 4))
        cb_d = ttk.Combobox(flt, textvariable=self.var_domain, values=["Todos"] + list(DOMAIN_LABELS.keys()), width=18, state="readonly")
        cb_d.pack(side="left", padx=(0, 10))
        cb_d.bind("<<ComboboxSelected>>", lambda _e: self._refresh_findings_table())

        tk.Label(flt, text="Confiança:", bg=SURFACE, fg=MUTED).pack(side="left", padx=(0, 4))
        cb_c = ttk.Combobox(flt, textvariable=self.var_conf, values=["Todas", "definitiva", "alta", "media", "baixa", "info"], width=12, state="readonly")
        cb_c.pack(side="left")
        cb_c.bind("<<ComboboxSelected>>", lambda _e: self._refresh_findings_table())

        cols = ("target", "verdict", "domain", "collector", "conf", "ts", "detail")
        wrap = ttk.Frame(tab)
        wrap.pack(fill="both", expand=True)
        self.tree_find = ttk.Treeview(wrap, columns=cols, show="headings", height=8)
        headers = [
            ("target", "Alvo", 210), ("verdict", "Veredito", 175), ("domain", "Domínio", 120),
            ("collector", "Coletor", 125), ("conf", "Confiança", 82), ("ts", "Data UTC", 145),
            ("detail", "Evidência / Detalhe", 340),
        ]
        for cid, label, w in headers:
            self.tree_find.heading(cid, text=label)
            self.tree_find.column(cid, width=w, anchor="w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree_find.yview)
        self.tree_find.configure(yscrollcommand=sb.set)
        self.tree_find.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree_find.bind("<<TreeviewSelect>>", self._on_select_finding)

        self.txt_detail = tk.Text(tab, height=6, bg=SURFACE2, fg=FG, insertbackground=FG, font=("Consolas", 8), relief="flat", padx=8, pady=6)
        self.txt_detail.pack(fill="x", pady=(4, 0))
        self.txt_detail.insert("1.0", "Selecione uma linha acima para ver detalhes completos, SHA-256, metadados PE e assinatura digital.")
        self.txt_detail.configure(state="disabled")

    def _build_tab_memory(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Memória RAM (Rust)")

        self.lbl_ram_detail = tk.Label(
            tab,
            text="Nenhuma leitura de memória executada ainda. Use 'Só Memória RAM (Rust)' ou 'Iniciar Varredura Completa'.",
            bg=SURFACE, fg=CYAN, font=("Consolas", 8), anchor="w", padx=10, pady=8,
        )
        self.lbl_ram_detail.pack(fill="x", pady=(6, 4))

        bar = tk.Frame(tab, bg=BG)
        bar.pack(fill="x", pady=(0, 4))
        tk.Label(bar, text="Top Processos por Uso de Memória (Working Set):", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.btn_scan_pid = ttk.Button(bar, text="🔍 Escanear PID Selecionado (Profundo)", command=self._on_scan_selected_pid, state="disabled")
        self.btn_scan_pid.pack(side="right")

        pane = ttk.Panedwindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True)

        # Top processos
        f_top = ttk.Frame(pane)
        pcols = ("pid", "name", "ws", "priv", "rwx", "pe", "scanned", "acc", "exe")
        self.tree_procs = ttk.Treeview(f_top, columns=pcols, show="headings", height=10)
        for cid, lbl, w in (
            ("pid", "PID", 70), ("name", "Processo", 180), ("ws", "Working Set", 100),
            ("priv", "Privada", 100), ("rwx", "RWX", 55), ("pe", "PE Oculto", 75),
            ("scanned", "Lido (MB)", 90), ("acc", "Acesso", 70), ("exe", "Caminho", 420),
        ):
            self.tree_procs.heading(cid, text=lbl)
            self.tree_procs.column(cid, width=w, anchor="w")
        sb_p = ttk.Scrollbar(f_top, orient="vertical", command=self.tree_procs.yview)
        self.tree_procs.configure(yscrollcommand=sb_p.set)
        self.tree_procs.pack(side="left", fill="both", expand=True)
        sb_p.pack(side="right", fill="y")
        self.tree_procs.bind("<<TreeviewSelect>>", lambda _e: self.btn_scan_pid.configure(state="normal" if (self.tree_procs.selection() and not self.busy) else "disabled"))
        pane.add(f_top, weight=3)

        # Achados de memória
        f_mf = ttk.Frame(pane)
        tk.Label(f_mf, text="Achados em Memória RAM (Assinaturas ASCII/UTF-16LE, PE Manual-Mapped, RWX):", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(4, 2))
        mcols = ("pid", "proc", "target", "cat", "conf", "addr", "detail")
        self.tree_memfind = ttk.Treeview(f_mf, columns=mcols, show="headings", height=7)
        for cid, lbl, w in (
            ("pid", "PID", 65), ("proc", "Processo", 150), ("target", "Alvo", 210),
            ("cat", "Categoria", 145), ("conf", "Confiança", 80), ("addr", "Endereço", 115),
            ("detail", "Detalhe", 390),
        ):
            self.tree_memfind.heading(cid, text=lbl)
            self.tree_memfind.column(cid, width=w, anchor="w")
        sb_m = ttk.Scrollbar(f_mf, orient="vertical", command=self.tree_memfind.yview)
        self.tree_memfind.configure(yscrollcommand=sb_m.set)
        self.tree_memfind.pack(side="left", fill="both", expand=True)
        sb_m.pack(side="right", fill="y")
        pane.add(f_mf, weight=2)

    def _build_tab_timeline(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Linha do Tempo")
        cols = ("ts", "rec", "target", "col", "conf", "detail")
        self.tree_tl = ttk.Treeview(tab, columns=cols, show="headings")
        for cid, lbl, w in (
            ("ts", "Data UTC", 155), ("rec", "Recência", 95), ("target", "Alvo", 220),
            ("col", "Origem", 165), ("conf", "Confiança", 80), ("detail", "Detalhe", 460),
        ):
            self.tree_tl.heading(cid, text=lbl)
            self.tree_tl.column(cid, width=w, anchor="w")
        sb = ttk.Scrollbar(tab, orient="vertical", command=self.tree_tl.yview)
        self.tree_tl.configure(yscrollcommand=sb.set)
        self.tree_tl.pack(side="left", fill="both", expand=True, pady=(6, 0))
        sb.pack(side="right", fill="y", pady=(6, 0))

    def _build_tab_coverage(self) -> None:
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Cobertura & Log")
        pane = ttk.Panedwindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True, pady=(6, 0))

        f_c = ttk.Frame(pane)
        cols = ("name", "state", "ms", "items", "finds", "msg")
        self.tree_cov = ttk.Treeview(f_c, columns=cols, show="headings", height=11)
        for cid, lbl, w in (
            ("name", "Coletor", 250), ("state", "Estado", 130), ("ms", "Tempo", 75),
            ("items", "Itens", 75), ("finds", "Achados", 70), ("msg", "Resumo / Restrições", 560),
        ):
            self.tree_cov.heading(cid, text=lbl)
            self.tree_cov.column(cid, width=w, anchor="w")
        sb = ttk.Scrollbar(f_c, orient="vertical", command=self.tree_cov.yview)
        self.tree_cov.configure(yscrollcommand=sb.set)
        self.tree_cov.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        pane.add(f_c, weight=3)

        self.txt_log = tk.Text(pane, height=7, bg="#070a10", fg=MUTED, font=("Consolas", 8), relief="flat", padx=8, pady=6)
        pane.add(self.txt_log, weight=1)

    # ---------------- Eventos & Ações ----------------

    def _log(self, msg: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.txt_log.insert("end", f"[{stamp}] {msg}\n")
        self.txt_log.see("end")

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.btn_scan.configure(state=state)
        self.btn_mem.configure(state=state)
        if busy:
            self.btn_scan_pid.configure(state="disabled")
        elif self.tree_procs.selection():
            self.btn_scan_pid.configure(state="normal")

    def _on_toggle_total(self) -> None:
        on = self.var_total.get()
        for v in (self.var_mem, self.var_mem_deep, self.var_usn, self.var_browsers, self.var_amcache, self.var_disk):
            v.set(on)

    def _on_elevate(self) -> None:
        if relaunch_elevated(["--gui"]):
            self.root.destroy()
        else:
            messagebox.showwarning("UAC", "Elevação cancelada ou indisponível.")

    def _on_start_full(self) -> None:
        if self.busy:
            return
        try:
            days = max(1, int(self.var_days.get().strip() or "30"))
        except ValueError:
            days = 30
        cfg = ScanConfig(
            profile=self.var_profile.get(),
            forense_total=self.var_total.get(),
            deep_disk=self.var_disk.get(),
            enable_usn=self.var_usn.get(),
            enable_browsers=self.var_browsers.get(),
            enable_amcache=self.var_amcache.get(),
            enable_memory_rust=self.var_mem.get(),
            deep_memory=self.var_mem_deep.get(),
            recent_days=days,
            no_color=True,
        )
        self._set_busy(True)
        self.progress.configure(value=0)
        self.var_status.set("Iniciando auditoria completa (18 coletores)...")
        self._log(f"Iniciando varredura: perfil={cfg.profile}, modo={cfg.mode_label}, admin={self.admin}")

        def _worker() -> None:
            def _cb(idx: int, total: int, col: Any, st: Any) -> None:
                self.events.put(("scan_progress", (idx, total, col.name, col.label, st)))

            try:
                rep = run_scan(cfg, progress_cb=_cb)
                self.events.put(("scan_done", rep))
            except Exception as exc:
                self.events.put(("error", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_start_mem_only(self, target_pid: Optional[int] = None) -> None:
        if self.busy:
            return
        if not find_memscan_binary():
            messagebox.showerror(
                "Motor Rust não encontrado",
                "rawsearcher_memscan.exe ainda não foi compilado.\nExecute .\\build_rust.ps1 no diretório do projeto.",
            )
            return
        self._set_busy(True)
        self.progress.configure(value=0)
        deep = bool(self.var_mem_deep.get() or self.var_total.get() or target_pid is not None)
        lbl = f"PID {target_pid} (profundo)" if target_pid is not None else ("profunda" if deep else "padrão")
        self.var_status.set(f"Executando scanner de memória Rust ({lbl})...")
        self._log(f"Rust MemScan iniciado ({lbl})...")
        profile = self.var_profile.get()

        def _worker() -> None:
            def _pcb(ev: dict[str, Any]) -> None:
                self.events.put(("mem_progress", ev))

            data, err = run_rust_memscan(
                profile=profile,
                deep=deep,
                target_pid=target_pid,
                exclude_pids=[os.getpid()] if target_pid is None else [],
                progress_cb=_pcb,
                timeout=180 if deep else 90,
            )
            if data is None:
                self.events.put(("error", err))
            else:
                self.events.put(("mem_done", (data, target_pid)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_scan_selected_pid(self) -> None:
        sel = self.tree_procs.selection()
        if not sel:
            return
        vals = self.tree_procs.item(sel[0], "values")
        if vals and str(vals[0]).isdigit():
            self._on_start_mem_only(target_pid=int(vals[0]))

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "scan_progress":
                    idx, total, cname, clabel, st = payload
                    if st is None:
                        pct = ((idx - 1) / max(1, total)) * 100.0
                        self.progress.configure(value=pct)
                        self.var_status.set(f"[{idx:02d}/{total:02d}] {clabel}...")
                    else:
                        pct = (idx / max(1, total)) * 100.0
                        self.progress.configure(value=pct)
                        self._log(f"[{idx:02d}/{total:02d}] {cname}: {st.state.upper()} ({st.duration_ms}ms, {st.findings_count} achado(s)) — {st.message}")
                elif kind == "scan_done":
                    self._apply_report(payload)
                    self._set_busy(False)
                elif kind == "mem_progress":
                    done = int(payload.get("done") or 0)
                    total = max(1, int(payload.get("total") or 1))
                    mb = float(payload.get("scanned_mb") or 0.0)
                    proc = payload.get("process") or ""
                    self.progress.configure(value=(done / total) * 100.0)
                    self.var_status.set(f"Rust MemScan: {done}/{total} processos ({mb:.1f} MB lidos) — {proc}")
                elif kind == "mem_done":
                    data, tpid = payload
                    self._apply_memory_data(data, single_pid=tpid)
                    self.nb.select(1)
                    self._set_busy(False)
                elif kind == "error":
                    self._set_busy(False)
                    self.var_status.set(f"Erro: {payload}")
                    self._log(f"ERRO: {payload}")
                    messagebox.showerror("Erro na varredura", str(payload))
        except queue.Empty:
            pass
        self.root.after(80, self._poll_events)

    def _apply_report(self, rep: ScanReport) -> None:
        self.report = rep
        self.progress.configure(value=100)
        self.var_status.set(f"Concluído em {rep.duration_seconds:.2f}s — {rep.overall_verdict}")
        self._log(f"CONCLUÍDO: {rep.overall_verdict} ({rep.total_unique_findings} achados únicos em {rep.duration_seconds:.2f}s)")

        lv, ls = self.card_verdict
        lv.configure(text=rep.overall_verdict, fg=_verdict_color(rep.overall_verdict))
        ls.configure(text=rep.overall_reason[:68])

        cov = rep.coverage_summary
        cv, cs = self.card_cov
        cv.configure(text=f"{cov['coverage_percent']}%", fg=GREEN if rep.is_admin else YELLOW)
        cs.configure(text=f"{cov['ok']} OK · {cov['partial_no_admin']} parcial · {cov['skipped']} pulados · {cov['errors']} erros")

        nv, ns = self.card_counts
        nv.configure(text=f"{len(rep.targets)} alvo(s)", fg=PURPLE if rep.antiforensics_alerts else CYAN)
        ns.configure(text=f"{rep.total_unique_findings} únicos · {len(rep.antiforensics_alerts)} alerta(s) anti-forense")

        self.btn_open_html.configure(state="normal")
        self.btn_save_html.configure(state="normal")
        self.btn_save_json.configure(state="normal")

        self._refresh_findings_table()

        # Timeline
        self.tree_tl.delete(*self.tree_tl.get_children())
        for ev in rep.timeline:
            self.tree_tl.insert("", "end", values=(ev.timestamp_utc, ev.recency_bucket, ev.target, f"{ev.collector}/{ev.category}", ev.confidence, ev.detail[:180]))

        # Cobertura
        self.tree_cov.delete(*self.tree_cov.get_children())
        for st in rep.collector_statuses:
            extra = f" | Restrito: {', '.join(st.restricted_items)}" if st.restricted_items else ""
            self.tree_cov.insert("", "end", values=(f"{st.name} ({st.label[:28]})", st.state, f"{st.duration_ms}ms", st.items_checked, st.findings_count, st.message + extra))

        if rep.memory_summary:
            self._apply_memory_data(rep.memory_summary, single_pid=None)

    def _apply_memory_data(self, data: dict[str, Any], single_pid: Optional[int]) -> None:
        sr = data.get("system_ram") or {}
        st = data.get("stats") or {}
        load = sr.get("memory_load_pct", 0)
        rv, rs = self.card_ram
        rv.configure(text=f"{load}% ({_fmt_gb(sr.get('used_phys_bytes'))} / {_fmt_gb(sr.get('total_phys_bytes'))})", fg=RED if load >= 90 else (YELLOW if load >= 75 else GREEN))
        rs.configure(text=f"Lido: {st.get('scanned_mb', 0):.1f} MB · {st.get('total_rwx_regions', 0)} RWX · {st.get('total_unbacked_pe', 0)} PE oculto")

        self.lbl_ram_detail.configure(
            text=(
                f"RAM Física: {_fmt_gb(sr.get('used_phys_bytes'))} / {_fmt_gb(sr.get('total_phys_bytes'))} ({load}%)  |  "
                f"Livre: {_fmt_gb(sr.get('avail_phys_bytes'))}  |  "
                f"Commit: {_fmt_gb(sr.get('commit_total_bytes'))} / {_fmt_gb(sr.get('commit_limit_bytes'))}  |  "
                f"Kernel Pool: {_fmt_mb(sr.get('kernel_paged_bytes'))} pag. / {_fmt_mb(sr.get('kernel_nonpaged_bytes'))} não-pag.  |  "
                f"Handles: {sr.get('handle_count', 0)}  |  Tempo Rust: {data.get('duration_ms', 0)}ms ({data.get('workers', 1)} threads)"
            )
        )

        if single_pid is None:
            self.mem_data = data
            self.tree_procs.delete(*self.tree_procs.get_children())
            for p in data.get("top_processes") or []:
                self.tree_procs.insert(
                    "", "end",
                    values=(
                        p["pid"], p["name"], _fmt_mb(p["working_set_bytes"]), _fmt_mb(p["private_bytes"]),
                        p["rwx_regions"], p["unbacked_pe"], f"{p['scanned_bytes'] / 1048576:.1f}",
                        "OK" if p["accessible"] else "NEGADO", p["exe"],
                    ),
                )
            self.tree_memfind.delete(*self.tree_memfind.get_children())

        finds = data.get("findings") or []
        for f in finds:
            self.tree_memfind.insert(
                "", "end",
                values=(f["pid"], f["process_name"], f["target"], f["category"], f["confidence"], f["address"], f["detail"]),
            )
        self.progress.configure(value=100)
        scope_txt = f"PID {single_pid}" if single_pid is not None else f"{st.get('processes_scanned', 0)} processos"
        self.var_status.set(f"Rust MemScan ({scope_txt}): {st.get('scanned_mb', 0):.1f} MB lidos em {data.get('duration_ms', 0)}ms — {len(finds)} achado(s).")
        self._log(f"Rust MemScan ({scope_txt}): {st.get('scanned_mb', 0):.1f} MB, {st.get('regions_checked', 0)} regiões, {len(finds)} achado(s).")

    def _refresh_findings_table(self) -> None:
        self.tree_find.delete(*self.tree_find.get_children())
        self._finding_rows.clear()
        if not self.report:
            return
        q = self.var_search.get().strip().lower()
        dom = self.var_domain.get()
        conf = self.var_conf.get()
        for t in self.report.targets:
            if dom != "Todos" and t.domain != dom:
                continue
            for f in t.findings:
                if conf != "Todas" and f.confidence != conf:
                    continue
                hay = f"{t.target} {f.collector} {f.category} {f.detail} {f.path or ''} {f.sha256 or ''}".lower()
                if q and q not in hay:
                    continue
                iid = self.tree_find.insert(
                    "", "end",
                    values=(t.target, t.verdict, DOMAIN_LABELS.get(t.domain, t.domain), f"{f.collector}/{f.category}", f.confidence, f.timestamp_utc or ("AGORA" if f.active_now else "-"), f.detail[:180]),
                )
                self._finding_rows[iid] = {"target": t, "finding": f}

    def _on_select_finding(self, _evt: Any) -> None:
        sel = self.tree_find.selection()
        if not sel or sel[0] not in self._finding_rows:
            return
        row = self._finding_rows[sel[0]]
        t, f = row["target"], row["finding"]
        lines = [
            f"Alvo      : {t.target}  |  Veredito: {t.verdict}  |  Score: {t.score} (bruto {t.raw_score})  |  Fontes: {', '.join(t.independent_sources)}",
            f"Origem    : {f.collector}/{f.category}  |  Confiança: {f.confidence}  |  Ocorrências: {f.occurrences}  |  Data UTC: {f.timestamp_utc or '-'}",
            f"Detalhe   : {f.detail}",
        ]
        if f.path:
            lines.append(f"Caminho   : {f.path}")
        if f.sha256:
            lines.append(f"SHA-256   : {f.sha256}")
        if f.pe_info:
            lines.append("PE Info   : " + " | ".join(f"{k}={v}" for k, v in f.pe_info.items()))
        if f.signer:
            lines.append(f"Assinatura: {f.signer.get('status')} ({f.signer.get('subject') or '-'})")
        self.txt_detail.configure(state="normal")
        self.txt_detail.delete("1.0", "end")
        self.txt_detail.insert("1.0", "\n".join(lines))
        self.txt_detail.configure(state="disabled")

    def _on_open_html(self) -> None:
        if not self.report:
            return
        tmp = os.path.join(tempfile.gettempdir(), f"rawsearcher_{datetime.now():%Y%m%d_%H%M%S}.html")
        write_html_report(self.report, tmp)
        webbrowser.open(f"file:///{tmp.replace(os.sep, '/')}")

    def _on_save_html(self) -> None:
        if not self.report:
            return
        host = self.report.host_info.get("computer_name", "PC")
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"relatorio_rawsearcher_{host}_{datetime.now():%Y%m%d_%H%M%S}.html",
            filetypes=[("Relatório HTML", "*.html")],
        )
        if path:
            write_html_report(self.report, path)
            self._log(f"HTML salvo em: {path}")

    def _on_save_json(self) -> None:
        if not self.report:
            return
        host = self.report.host_info.get("computer_name", "PC")
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=f"relatorio_rawsearcher_{host}_{datetime.now():%Y%m%d_%H%M%S}.json",
            filetypes=[("Relatório JSON RAWSearcher", "*.json")],
        )
        if path:
            digest = write_json_report(self.report, path)
            self._log(f"JSON salvo em: {path} (SHA-256={digest})")
            messagebox.showinfo("JSON salvo", f"Salvo com sucesso!\n\nSHA-256 de integridade:\n{digest}")

    def _on_verify_json(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("Relatório JSON", "*.json")])
        if not path:
            return
        ok, msg, stored, computed = verify_json_report(path)
        body = f"{msg}\n\nRegistrado: {stored or '-'}\nCalculado : {computed or '-'}"
        if ok:
            messagebox.showinfo("Verificação SHA-256", body)
        else:
            messagebox.showerror("Verificação SHA-256", body)


def launch_gui() -> int:
    _enable_hidpi()
    root = tk.Tk()
    UnitSearchApp(root)
    root.mainloop()
    return 0
