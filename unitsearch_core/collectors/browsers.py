"""Coletor [16]: Histórico de downloads de navegadores (Chromium & Firefox) — somente leitura e filtrado."""

from __future__ import annotations

import glob
import os
import sqlite3

from ..models import (
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    Finding,
    STATE_OK,
    STATE_SKIPPED,
)
from ..utils import copy_sqlite_to_temp, make_temp_dir, unix_to_iso, webkit_time_to_iso
from . import BaseCollector, ScanContext


def _discover_chromium_history_dbs() -> list[tuple[str, str]]:
    localapp = os.environ.get("LOCALAPPDATA", "")
    appdata = os.environ.get("APPDATA", "")
    bases = [
        ("Chrome", os.path.join(localapp, r"Google\Chrome\User Data")),
        ("Edge", os.path.join(localapp, r"Microsoft\Edge\User Data")),
        ("Brave", os.path.join(localapp, r"BraveSoftware\Brave-Browser\User Data")),
        ("Vivaldi", os.path.join(localapp, r"Vivaldi\User Data")),
        ("Chromium", os.path.join(localapp, r"Chromium\User Data")),
        ("Opera", os.path.join(appdata, r"Opera Software\Opera Stable")),
        ("Opera GX", os.path.join(appdata, r"Opera Software\Opera GX Stable")),
    ]
    found: list[tuple[str, str]] = []
    for name, bdir in bases:
        if not bdir or not os.path.isdir(bdir):
            continue
        direct = os.path.join(bdir, "History")
        if os.path.isfile(direct):
            found.append((name, direct))
        for prof in ("Default", "Profile *"):
            for p in glob.glob(os.path.join(bdir, prof, "History")):
                if os.path.isfile(p):
                    found.append((f"{name} ({os.path.basename(os.path.dirname(p))})", p))
    return found


def _discover_firefox_dbs() -> list[tuple[str, str]]:
    appdata = os.environ.get("APPDATA", "")
    bases = [
        ("Firefox", os.path.join(appdata, r"Mozilla\Firefox\Profiles")),
        ("LibreWolf", os.path.join(appdata, r"librewolf\Profiles")),
        ("Waterfox", os.path.join(appdata, r"Waterfox\Profiles")),
    ]
    found: list[tuple[str, str]] = []
    for name, bdir in bases:
        if not bdir or not os.path.isdir(bdir):
            continue
        for p in glob.glob(os.path.join(bdir, "*", "places.sqlite")):
            if os.path.isfile(p):
                found.append((f"{name} ({os.path.basename(os.path.dirname(p))})", p))
    return found


class BrowsersCollector(BaseCollector):
    name = "browsers"
    label = "Downloads de navegadores (Chrome, Edge, Brave, Opera/GX, Firefox)"
    requires_admin = False
    deep_only = True

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        if not (ctx.config.forense_total or ctx.config.enable_browsers):
            return False, "Use --forense-total ou --navegadores para ativar"
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        browsers_scanned = 0

        with make_temp_dir() as tmp:
            # 1. Navegadores Chromium (downloads + downloads_url_chains)
            for idx, (bname, db_path) in enumerate(_discover_chromium_history_dbs()):
                copied = copy_sqlite_to_temp(db_path, tmp, prefix=f"ch_{idx}")
                if not copied:
                    continue
                browsers_scanned += 1
                try:
                    con = sqlite3.connect(f"file:{copied}?mode=ro", uri=True)
                    cur = con.cursor()
                    cur.execute(
                        """
                        SELECT d.target_path, d.tab_url, d.start_time, d.total_bytes,
                               COALESCE((SELECT group_concat(c.url, ' -> ')
                                         FROM downloads_url_chains c WHERE c.id = d.id), '')
                        FROM downloads d
                        ORDER BY d.start_time DESC
                        LIMIT 2000
                        """
                    )
                    for target_path, tab_url, start_time, total_bytes, chain_urls in cur.fetchall():
                        checked += 1
                        tp = str(target_path or "")
                        urls = f"{tab_url or ''} {chain_urls or ''}".strip()
                        if ctx.is_self(path=tp):
                            continue
                        hits = (ctx.signatures.match_path(tp) if tp else []) + (ctx.signatures.match_text(urls) if urls else [])
                        hits = ctx.signatures.disambiguate_hits(hits, f"{tp} {urls}")
                        if not hits:
                            continue
                        ts = webkit_time_to_iso(int(start_time or 0))
                        exists = bool(tp and os.path.exists(tp))
                        st = "existe" if exists else "APAGADO"
                        sz_mb = (total_bytes or 0) / (1024 * 1024)
                        for h in hits:
                            if h.is_generic:
                                continue
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="download_navegador",
                                    detail=f"[{bname}] Download: {tp or '?'} ({sz_mb:.1f} MB, {st}) | URL={(tab_url or chain_urls or '-')[:180]}",
                                    weight=9 if h.rule.domain != "contextual" else 2,
                                    confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"dl:{h.rule.name}:{(tp or urls[:100]).lower()}",
                                    timestamp_utc=ts,
                                    path=tp or None,
                                    extra={"browser": bname, "url": (tab_url or chain_urls or "")[:300]},
                                )
                            )
                    con.close()
                except sqlite3.Error:
                    continue

            # 2. Firefox / derivados (downloads em moz_annos + moz_places)
            for idx, (bname, db_path) in enumerate(_discover_firefox_dbs()):
                copied = copy_sqlite_to_temp(db_path, tmp, prefix=f"ff_{idx}")
                if not copied:
                    continue
                browsers_scanned += 1
                try:
                    con = sqlite3.connect(f"file:{copied}?mode=ro", uri=True)
                    cur = con.cursor()
                    cur.execute(
                        """
                        SELECT p.url, a.content, a.dateAdded
                        FROM moz_annos a
                        JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id
                        JOIN moz_places p ON a.place_id = p.id
                        WHERE attr.name = 'downloads/destinationFileURI'
                        ORDER BY a.dateAdded DESC
                        LIMIT 2000
                        """
                    )
                    for url, dest_uri, date_added in cur.fetchall():
                        checked += 1
                        dest = str(dest_uri or "").replace("file:///", "").replace("/", "\\")
                        url_s = str(url or "")
                        if ctx.is_self(path=dest):
                            continue
                        hits = (ctx.signatures.match_path(dest) if dest else []) + (ctx.signatures.match_text(url_s) if url_s else [])
                        hits = ctx.signatures.disambiguate_hits(hits, f"{dest} {url_s}")
                        if not hits:
                            continue
                        ts = unix_to_iso(int(date_added or 0) / 1_000_000.0) if date_added else None
                        for h in hits:
                            if h.is_generic:
                                continue
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="download_navegador",
                                    detail=f"[{bname}] Download: {dest or '?'} | URL={url_s[:180]}",
                                    weight=9 if h.rule.domain != "contextual" else 2,
                                    confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"dl:{h.rule.name}:{(dest or url_s[:100]).lower()}",
                                    timestamp_utc=ts,
                                    path=dest or None,
                                    extra={"browser": bname, "url": url_s[:300]},
                                )
                            )
                    con.close()
                except sqlite3.Error:
                    continue

        return findings, self.make_status(
            state=STATE_OK,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} downloads verificados em {browsers_scanned} perfil(is) de navegador",
        )
