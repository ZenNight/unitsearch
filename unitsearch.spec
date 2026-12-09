# -*- mode: python ; coding: utf-8 -*-
"""Configuração PyInstaller para gerar dist\\RAWSearcher.exe (CLI + GUI + motor Rust embutido)."""

import os

extra_bins = []
for cand in (
    os.path.join("bin", "rawsearcher_memscan.exe"),
    os.path.join("rust_memscan", "target", "release", "rawsearcher_memscan.exe"),
):
    if os.path.isfile(cand):
        extra_bins.append((cand, "."))
        break

a = Analysis(
    ["rawsearcher.py"],
    pathex=["."],
    binaries=extra_bins,
    datas=[],
    hiddenimports=[
        "unitsearch_core",
        "unitsearch_core.cli",
        "unitsearch_core.gui",
        "unitsearch_core.engine",
        "unitsearch_core.scoring",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["unittest", "test", "pydoc"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="RAWSearcher",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    uac_admin=False,  # Permite executar normalmente ou elevar via --elevar / botão na GUI
)
