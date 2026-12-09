"""Coletor [17]: Amcache.hve via arquivo offline ou Shadow Copies (VSS) com parser regf puro."""

from __future__ import annotations

import os
import re
from typing import Optional

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CollectorStatus,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
    STATE_SKIPPED,
)
from ..parsers.regf_hive import RegfHive
from ..utils import run_subprocess_safe
from . import BaseCollector, ScanContext

_SHADOW_PATH_RE = re.compile(r"(\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+)", re.IGNORECASE)


def _find_existing_shadow_copies() -> list[str]:
    """Lista volumes Shadow Copy já existentes (100% somente leitura, independente de idioma)."""
    rc, out, _err = run_subprocess_safe(["vssadmin", "list", "shadows"], timeout=15)
    if rc != 0 or not out:
        return []
    found = _SHADOW_PATH_RE.findall(out)
    # Mais recente costuma ser o último listado
    seen: set[str] = set()
    uniq: list[str] = []
    for s in reversed(found):
        low = s.lower()
        if low not in seen:
            seen.add(low)
            uniq.append(s)
    return uniq


def _create_temp_shadow_copy() -> tuple[Optional[str], Optional[str]]:
    """Cria um snapshot VSS temporário da unidade C: (APENAS quando --criar-vss for explicitamente pedido)."""
    ps = (
        "$r = ([wmiclass]'Win32_ShadowCopy').Create('C:\\', 'ClientAccessible');"
        "if ($r.ReturnValue -eq 0) { "
        "$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID };"
        "Write-Output ($r.ShadowID + '|' + $s.DeviceObject) }"
    )
    rc, out, _err = run_subprocess_safe(["powershell", "-NoProfile", "-Command", ps], timeout=35)
    if rc != 0 or "|" not in out:
        return None, None
    line = out.strip().splitlines()[-1].strip()
    sid, dev = line.split("|", 1)
    return sid.strip(), dev.strip()


def _delete_shadow_copy(shadow_id: str) -> None:
    if not shadow_id:
        return
    run_subprocess_safe(["vssadmin", "delete", "shadows", f"/shadow={shadow_id}", "/quiet"], timeout=20)


class AmcacheVssCollector(BaseCollector):
    name = "amcache_vss"
    label = "Amcache.hve (executáveis e drivers históricos via regf / VSS)"
    requires_admin = True
    deep_only = True

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        if not (ctx.config.forense_total or ctx.config.enable_amcache or ctx.config.amcache_file):
            return False, "Use --forense-total, --amcache ou --amcache-arquivo PATH para ativar"
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        source_path: Optional[str] = None
        source_label = ""
        created_shadow_id: Optional[str] = None

        try:
            if ctx.config.amcache_file:
                if not os.path.isfile(ctx.config.amcache_file):
                    return findings, self.make_status(
                        state=STATE_SKIPPED,
                        message=f"Arquivo não encontrado: {ctx.config.amcache_file}",
                    )
                source_path = ctx.config.amcache_file
                source_label = f"arquivo {os.path.basename(source_path)}"
            else:
                if not ctx.is_admin:
                    return findings, self.make_status(
                        state=STATE_PARTIAL_NO_ADMIN,
                        message="Acesso a Amcache.hve / Shadow Copies exige Administrador (ou use --amcache-arquivo)",
                        restricted_items=[r"C:\Windows\AppCompat\Programs\Amcache.hve"],
                    )
                # 1. Tenta Shadow Copies já existentes (100% read-only)
                for dev in _find_existing_shadow_copies():
                    cand = dev.rstrip("\\") + r"\Windows\AppCompat\Programs\Amcache.hve"
                    if os.path.exists(cand):
                        source_path = cand
                        source_label = f"ShadowCopy existente ({os.path.basename(dev)})"
                        break

                # 2. Somente se o usuário autorizou explicitamente --criar-vss
                if source_path is None and ctx.config.create_vss:
                    sid, dev = _create_temp_shadow_copy()
                    if sid and dev:
                        created_shadow_id = sid
                        cand = dev.rstrip("\\") + r"\Windows\AppCompat\Programs\Amcache.hve"
                        if os.path.exists(cand):
                            source_path = cand
                            source_label = "ShadowCopy temporário (--criar-vss)"

                if source_path is None:
                    return findings, self.make_status(
                        state=STATE_SKIPPED,
                        message="Nenhuma Shadow Copy existente com Amcache.hve (use --criar-vss como Admin ou --amcache-arquivo PATH)",
                    )

            hive = RegfHive.from_file(source_path)
            checked = 0

            # 1. InventoryApplicationFile (Win10/11)
            iaf = hive.open_key(r"Root\InventoryApplicationFile")
            if iaf is not None:
                for sk in hive.iter_subkeys(iaf):
                    checked += 1
                    vals = hive.read_values(sk)
                    lpath = str(vals.get("LowerCaseLongPath") or "")
                    pub = str(vals.get("Publisher") or "")
                    name = str(vals.get("Name") or "")
                    file_id = str(vals.get("FileId") or "")
                    sha1 = file_id[4:] if file_id.startswith("0000") and len(file_id) == 44 else file_id
                    if not lpath or ctx.is_self(path=lpath):
                        continue
                    hits = ctx.signatures.match_path(lpath) + (ctx.signatures.match_text(f"{pub} {name}") if (pub or name) else [])
                    hits = ctx.signatures.disambiguate_hits(hits, f"{lpath} {pub} {name}")
                    for h in hits:
                        if h.is_generic:
                            continue
                        exists = os.path.exists(lpath)
                        ex = "existe" if exists else "APAGADO"
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="amcache_arquivo",
                                detail=f"Amcache ({source_label}): {lpath} [{ex}] | pub={pub or '-'} | sha1={sha1[:16] or '-'}",
                                weight=11 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"amc:{h.rule.name}:{lpath.lower()}",
                                timestamp_utc=sk.timestamp_utc,
                                path=lpath,
                                extra={"sha1": sha1, "publisher": pub, "version": str(vals.get("Version") or "")},
                            )
                        )

            # 2. InventoryDriverBinary (drivers de kernel históricos, mesmo desinstalados!)
            idb = hive.open_key(r"Root\InventoryDriverBinary")
            if idb is not None:
                for sk in hive.iter_subkeys(idb):
                    checked += 1
                    vals = hive.read_values(sk)
                    dpath = str(vals.get("DriverName") or sk.name)
                    svc = str(vals.get("Service") or "")
                    comp = str(vals.get("DriverCompany") or "")
                    hits = ctx.signatures.match_service(svc, comp, dpath)
                    for h in hits:
                        if h.is_generic:
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="amcache_driver",
                                detail=f"Amcache Driver ({source_label}): {dpath} | svc={svc or '-'} | company={comp or '-'}",
                                weight=12 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_DEFINITIVE if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"amc_drv:{h.rule.name}:{dpath.lower()}",
                                timestamp_utc=sk.timestamp_utc,
                                path=dpath,
                            )
                        )

            # 3. InventoryApplication (programas instalados/desinstalados)
            ia = hive.open_key(r"Root\InventoryApplication")
            if ia is not None:
                for sk in hive.iter_subkeys(ia):
                    checked += 1
                    vals = hive.read_values(sk)
                    aname = str(vals.get("Name") or "")
                    pub = str(vals.get("Publisher") or "")
                    rpath = str(vals.get("RootDirPath") or "")
                    if not (aname or rpath):
                        continue
                    hits = ctx.signatures.match_text(f"{aname} {pub}") + (ctx.signatures.match_path(rpath) if rpath else [])
                    for h in ctx.signatures.disambiguate_hits(hits, f"{aname} {pub} {rpath}"):
                        if h.is_generic:
                            continue
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="amcache_app",
                                detail=f"Amcache App ({source_label}): {aname} | pub={pub or '-'} | dir={rpath or '-'}",
                                weight=10 if h.rule.domain != "contextual" else 2,
                                confidence=CONF_HIGH if h.rule.domain != "contextual" else CONF_INFO,
                                dedup_key=f"amc_app:{h.rule.name}:{aname.lower()}",
                                timestamp_utc=sk.timestamp_utc,
                                path=rpath or None,
                            )
                        )

            return findings, self.make_status(
                state=STATE_OK,
                items_checked=checked,
                findings_count=len(findings),
                message=f"{checked} entradas Amcache analisadas ({source_label})",
            )
        finally:
            if created_shadow_id:
                _delete_shadow_copy(created_shadow_id)
