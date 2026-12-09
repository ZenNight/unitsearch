"""Coletor [11]: $Recycle.Bin ($I* v1/v2), atalhos .lnk, JumpLists e Zone.Identifier ADS."""

from __future__ import annotations

import os

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    Finding,
    RECENCY_24H,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..parsers.lnk_jumplist import extract_jumplist_lnks, parse_lnk_file
from ..parsers.recycle_bin import parse_recycle_i_file
from ..utils import classify_recency, read_zone_identifier, unix_to_iso
from . import BaseCollector, ScanContext


class RecycleLnkCollector(BaseCollector):
    name = "recycle_lnk"
    label = "Lixeira ($Recycle.Bin $I*), atalhos .lnk, JumpLists e Zone.Identifier"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []

        # 1. $Recycle.Bin em todos os discos montados
        recent_deleted = 0
        for drv in ctx.drives:
            rb_root = os.path.join(drv["root"], "$Recycle.Bin")
            if not os.path.isdir(rb_root):
                continue
            try:
                sid_dirs = list(os.scandir(rb_root))
            except PermissionError:
                restricted.append(rb_root)
                continue
            except OSError:
                continue

            for sd in sid_dirs:
                if not sd.is_dir():
                    continue
                try:
                    items = list(os.scandir(sd.path))
                except PermissionError:
                    if not ctx.is_admin:
                        restricted.append(f"Lixeira de outro SID ({sd.name})")
                    continue
                except OSError:
                    continue

                for item in items:
                    if not item.is_file() or not item.name.upper().startswith("$I"):
                        continue
                    checked += 1
                    rec = parse_recycle_i_file(item.path)
                    if not rec or ctx.is_self(path=rec.original_path):
                        continue
                    if classify_recency(rec.deleted_utc, ctx.now_utc) == RECENCY_24H:
                        recent_deleted += 1
                    hits = ctx.signatures.match_path(rec.original_path)
                    for h in hits:
                        if h.is_generic:
                            continue
                        sz_mb = rec.original_size / (1024 * 1024)
                        r_state = "recuperável ($R existe)" if rec.data_file_exists else "somente metadado $I"
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="lixeira_item",
                                detail=f"APAGADO NA LIXEIRA: {rec.original_path} ({sz_mb:.2f} MB, {r_state})",
                                weight=10 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"rb:{h.rule.name}:{rec.original_path.lower()}",
                                timestamp_utc=rec.deleted_utc,
                                path=rec.original_path,
                                extra={"meta_file": item.path, "size_bytes": rec.original_size},
                            )
                        )
        ctx.recycle_recent_count = recent_deleted

        # 2. Atalhos .lnk (Desktop, Public Desktop, Start Menu, Recent, Quick Launch, TaskBar)
        env = os.environ
        userprof = env.get("USERPROFILE", "")
        appdata = env.get("APPDATA", "")
        progdata = env.get("ProgramData", r"C:\ProgramData")
        public = env.get("PUBLIC", r"C:\Users\Public")

        lnk_dirs = [
            os.path.join(userprof, "Desktop"),
            os.path.join(public, "Desktop"),
            os.path.join(appdata, r"Microsoft\Windows\Recent"),
            os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs"),
            os.path.join(progdata, r"Microsoft\Windows\Start Menu\Programs"),
            os.path.join(appdata, r"Microsoft\Internet Explorer\Quick Launch"),
        ]
        for ld in lnk_dirs:
            if not ld or not os.path.isdir(ld):
                continue
            for cur, _dirs, files in os.walk(ld, onerror=lambda _e: None):
                for fn in files:
                    if not fn.lower().endswith(".lnk"):
                        continue
                    lp = os.path.join(cur, fn)
                    checked += 1
                    lnk = parse_lnk_file(lp)
                    if not lnk:
                        continue
                    target_p = lnk.best_path
                    args = lnk.arguments
                    if ctx.is_self(path=target_p or lp):
                        continue
                    combined = f"{fn} {target_p} {args}"
                    hits = (ctx.signatures.match_path(target_p) if target_p else []) + ctx.signatures.match_text(f"{fn} {args}")
                    hits = ctx.signatures.disambiguate_hits(hits, combined)
                    if not hits:
                        continue
                    ts = lnk.access_utc or lnk.write_utc or unix_to_iso(os.path.getmtime(lp))
                    exists = bool(target_p and os.path.exists(target_p))
                    ex_lbl = "existe" if exists else "ALVO APAGADO"
                    for h in hits:
                        if h.is_generic:
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="atalho_lnk",
                                detail=f"Atalho '{fn}' -> {target_p or '?'} {args[:80]} [{ex_lbl}]".strip(),
                                weight=8 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"lnk:{h.rule.name}:{(target_p or fn).lower()}",
                                timestamp_utc=ts,
                                path=target_p or lp,
                                extra={"lnk_file": lp, "arguments": args[:200]},
                            )
                        )

        # 3. JumpLists (AutomaticDestinations & CustomDestinations)
        if appdata:
            jl_dirs = (
                os.path.join(appdata, r"Microsoft\Windows\Recent\AutomaticDestinations"),
                os.path.join(appdata, r"Microsoft\Windows\Recent\CustomDestinations"),
            )
            for jd in jl_dirs:
                if not os.path.isdir(jd):
                    continue
                try:
                    jfiles = list(os.scandir(jd))
                except OSError:
                    continue
                for jf in jfiles:
                    if not jf.is_file():
                        continue
                    checked += 1
                    lnks = extract_jumplist_lnks(jf.path, max_entries=150)
                    for lnk in lnks:
                        tp = lnk.best_path
                        if not tp or ctx.is_self(path=tp):
                            continue
                        hits = ctx.signatures.match_path(tp)
                        for h in hits:
                            if h.is_generic:
                                continue
                            ts = lnk.access_utc or lnk.write_utc or unix_to_iso(jf.stat().st_mtime)
                            ex = "existe" if os.path.exists(tp) else "APAGADO"
                            findings.append(
                                Finding(
                                    target=h.rule.name,
                                    domain=h.rule.domain,
                                    collector=self.name,
                                    category="jumplist",
                                    detail=f"JumpList ({jf.name}): {tp} [{ex}]",
                                    weight=8 if h.rule.domain != "contextual" else 2,
                                    confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                    dedup_key=f"jl:{h.rule.name}:{tp.lower()}",
                                    timestamp_utc=ts,
                                    path=tp,
                                )
                            )

        # 4. Zone.Identifier ADS em Downloads e Desktop (prova URL de origem do download!)
        for zdir in (os.path.join(userprof, "Downloads"), os.path.join(userprof, "Desktop")):
            if not zdir or not os.path.isdir(zdir):
                continue
            try:
                entries = list(os.scandir(zdir))
            except OSError:
                continue
            for e in entries[:500]:
                if not e.is_file() or ctx.is_self(path=e.path):
                    continue
                zone = read_zone_identifier(e.path)
                if not zone:
                    continue
                url = zone.get("HostUrl") or zone.get("ReferrerUrl") or ""
                if not url:
                    continue
                checked += 1
                hits = ctx.signatures.match_text(url) + ctx.signatures.match_basename(e.name, full_context=f"{e.path} {url}")
                for h in ctx.signatures.disambiguate_hits(hits, f"{e.path} {url}"):
                    if h.is_generic or h.rule.domain == "contextual":
                        continue
                    findings.append(
                        Finding(
                            target=h.rule.name,
                            domain=h.rule.domain,
                            collector=self.name,
                            category="zone_identifier_ads",
                            detail=f"Origem de download (Zone.Identifier): '{e.name}' baixado de {url[:220]}",
                            weight=8,
                            confidence=CONF_HIGH,
                            dedup_key=f"ads:{h.rule.name}:{e.path.lower()}",
                            timestamp_utc=unix_to_iso(e.stat().st_mtime),
                            path=e.path,
                            extra={"zone": zone},
                        )
                    )

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} itens da Lixeira ($I*), .lnk, JumpLists e Zone.Identifier analisados",
            restricted_items=restricted,
        )
