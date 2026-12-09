"""Schema de regras de assinatura e compilador com fronteiras anti-falso-positivo."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Optional

from ..models import CONF_HIGH


@dataclass(frozen=True)
class SignatureRule:
    """Regra estruturada e tipada de um alvo (emulador, cheat, macro, bypass, etc.)."""

    name: str
    domain: str
    exact_exes: tuple[str, ...] = ()
    generic_exes: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    driver_files: tuple[str, ...] = ()
    dos_devices: tuple[str, ...] = ()
    named_pipes: tuple[str, ...] = ()
    registry_keys: tuple[str, ...] = ()
    path_regexes: tuple[str, ...] = ()
    name_regexes: tuple[str, ...] = ()
    pe_regexes: tuple[str, ...] = ()
    signer_regexes: tuple[str, ...] = ()
    window_regexes: tuple[str, ...] = ()
    dll_regexes: tuple[str, ...] = ()
    domain_regexes: tuple[str, ...] = ()
    android_packages: tuple[str, ...] = ()
    adb_ports: tuple[int, ...] = ()
    base_confidence: str = CONF_HIGH
    description: str = ""
    disambiguate_over: tuple[str, ...] = ()


@dataclass
class CompiledRule:
    """Versão pré-compilada de SignatureRule para buscas rápidas em grande volume."""

    rule: SignatureRule
    exact_exes: frozenset[str]
    generic_exes: frozenset[str]
    services: frozenset[str]
    driver_files: frozenset[str]
    dos_devices_re: tuple[re.Pattern[str], ...]
    named_pipes_re: tuple[re.Pattern[str], ...]
    path_re: tuple[re.Pattern[str], ...]
    name_re: tuple[re.Pattern[str], ...]
    pe_re: tuple[re.Pattern[str], ...]
    signer_re: tuple[re.Pattern[str], ...]
    window_re: tuple[re.Pattern[str], ...]
    dll_re: tuple[re.Pattern[str], ...]
    domain_re: tuple[re.Pattern[str], ...]
    android_packages: frozenset[str]
    adb_ports: frozenset[int]

    @property
    def name(self) -> str:
        return self.rule.name

    @property
    def domain(self) -> str:
        return self.rule.domain


@dataclass
class MatchHit:
    """Resultado de correspondência de uma assinatura."""

    rule: CompiledRule
    match_kind: str  # exact_exe | generic_exe | path | name | pe | signer | window | dll | service | ...
    matched_token: str
    is_generic: bool = False


def _compile_many(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    out: list[re.Pattern[str]] = []
    for p in patterns:
        if p:
            out.append(re.compile(p, re.IGNORECASE))
    return tuple(out)


def compile_rule(rule: SignatureRule) -> CompiledRule:
    return CompiledRule(
        rule=rule,
        exact_exes=frozenset(x.lower() for x in rule.exact_exes),
        generic_exes=frozenset(x.lower() for x in rule.generic_exes),
        services=frozenset(x.lower() for x in rule.services),
        driver_files=frozenset(x.lower() for x in rule.driver_files),
        dos_devices_re=_compile_many(rule.dos_devices),
        named_pipes_re=_compile_many(rule.named_pipes),
        path_re=_compile_many(rule.path_regexes),
        name_re=_compile_many(rule.name_regexes),
        pe_re=_compile_many(rule.pe_regexes),
        signer_re=_compile_many(rule.signer_regexes),
        window_re=_compile_many(rule.window_regexes),
        dll_re=_compile_many(rule.dll_regexes),
        domain_re=_compile_many(rule.domain_regexes),
        android_packages=frozenset(x.lower() for x in rule.android_packages),
        adb_ports=frozenset(rule.adb_ports),
    )


# Allowlist global para evitar falsos positivos conhecidos
GLOBAL_ALLOWLIST_PATTERNS = (
    r"(?:^|[\\/])(?:rawsearcher|unitsearch)(?:\.py|\.exe|\.spec|_gui\.pyw|_memscan\.exe|_core)(?:[\\/]|$)",
    r"(?:^|[\\/])relatorio_(?:rawsearcher|unitsearch)_",
    r"\b(?:memusage|memutil|libmemusage|libmemutil|memupdate)\b",
    r"\b(?:equinox|lenox|samsung[\s_.-]?knox|knox[\s_.-]?client|knox[\s_.-]?guard|anox)\b",
    r"\b(?:substk|libstk|webstk)\b",
    r"\b(?:marvel\s*rivals|naraka|once\s*human|netease\s*cloud\s*music|cloudmusic\.exe|identity\s*v|dead\s*by\s*daylight|fragpunk|blood\s*strike\s*pc)\b",
    r"\bmicrosoft\.(?:netcore|android|mono|aot|maui|xamarin)[^\s\\]*android-x86",
    r"(?:^|[\\/])dotnet[\\/]packs[\\/]microsoft\.",
    r"(?:^|[\\/])visual\s*studio[\\/]packages[\\/]microsoft\.",
    r"(?:^|[\\/])windows[\\/]winsxs[\\/]",
    r"(?:^|[\\/])windows[\\/]servicing[\\/]",
    r"(?:^|[\\/])program\s+files[\\/]windows\s+defender[\\/]",
)

GLOBAL_ALLOWLIST_RE = tuple(re.compile(p, re.IGNORECASE) for p in GLOBAL_ALLOWLIST_PATTERNS)


def is_globally_allowlisted(text: str) -> bool:
    if not text:
        return False
    return any(rx.search(text) for rx in GLOBAL_ALLOWLIST_RE)


@dataclass
class SignatureDatabase:
    """Índice compilado de todas as regras ativas + hashes SHA-256 extras."""

    profile: str
    rules: list[CompiledRule]
    known_hashes: dict[str, dict[str, str]] = field(default_factory=dict)
    _by_exe: dict[str, list[CompiledRule]] = field(default_factory=dict, init=False)
    _by_generic_exe: dict[str, list[CompiledRule]] = field(default_factory=dict, init=False)
    _by_service: dict[str, list[CompiledRule]] = field(default_factory=dict, init=False)
    _by_driver: dict[str, list[CompiledRule]] = field(default_factory=dict, init=False)
    _by_name: dict[str, CompiledRule] = field(default_factory=dict, init=False)
    _by_port: dict[int, list[CompiledRule]] = field(default_factory=dict, init=False)
    _basename_prefilter: Optional[re.Pattern[str]] = field(default=None, init=False)

    def __post_init__(self) -> None:
        prefilter_parts: list[str] = []
        for cr in self.rules:
            self._by_name[cr.name] = cr
            for exe in cr.exact_exes:
                self._by_exe.setdefault(exe, []).append(cr)
            for exe in cr.generic_exes:
                self._by_generic_exe.setdefault(exe, []).append(cr)
            for svc in cr.services:
                self._by_service.setdefault(svc, []).append(cr)
            for drv in cr.driver_files:
                self._by_driver.setdefault(drv, []).append(cr)
            for port in cr.adb_ports:
                self._by_port.setdefault(port, []).append(cr)
            for p in cr.rule.name_regexes:
                if p:
                    prefilter_parts.append(f"(?:{p})")
            for p in cr.rule.dll_regexes:
                if p:
                    prefilter_parts.append(f"(?:{p})")
        if prefilter_parts:
            try:
                self._basename_prefilter = re.compile("|".join(prefilter_parts), re.IGNORECASE)
            except re.error:
                self._basename_prefilter = None

    def get_rule(self, name: str) -> Optional[CompiledRule]:
        return self._by_name.get(name)

    def lookup_hash(self, sha256_hex: Optional[str]) -> Optional[dict[str, str]]:
        if not sha256_hex:
            return None
        return self.known_hashes.get(sha256_hex.lower())

    def disambiguate_hits(self, hits: list[MatchHit], context: str = "") -> list[MatchHit]:
        """Remove atribuições duplicadas (ex.: MSI App Player vence BlueStacks quando _msi presente)."""
        if len(hits) <= 1:
            return hits
        low_ctx = (context or "").lower()
        # Caso explícito hd-player.exe: se o contexto indicar MSI, descarta BlueStacks;
        # se indicar BlueStacks (não-MSI), descarta MSI App Player.
        names = {h.rule.name for h in hits}
        if "MSI App Player" in names and "BlueStacks" in names:
            is_msi = any(k in low_ctx for k in ("bluestacks_msi", "msi app player", "msiappplayer", "\\msi\\"))
            if is_msi:
                hits = [h for h in hits if h.rule.name != "BlueStacks"]
            else:
                hits = [h for h in hits if h.rule.name != "MSI App Player"]

        # Caso disambiguate_over genérico
        remaining_names = {h.rule.name for h in hits}
        suppressed: set[str] = set()
        for h in hits:
            for weaker in h.rule.rule.disambiguate_over:
                if weaker in remaining_names and not h.is_generic:
                    suppressed.add(weaker)
        if suppressed:
            hits = [h for h in hits if h.rule.name not in suppressed]

        # Deduplica por nome da regra mantendo o match mais forte
        best: dict[str, MatchHit] = {}
        priority = {
            "exact_exe": 5, "service": 5, "driver": 5, "dos_device": 5,
            "pe": 5, "signer": 4, "dll": 4, "named_pipe": 4,
            "path": 3, "window": 3, "name": 2, "domain": 2, "generic_exe": 1,
        }
        for h in hits:
            prev = best.get(h.rule.name)
            if prev is None or priority.get(h.match_kind, 0) > priority.get(prev.match_kind, 0):
                best[h.rule.name] = h
        return list(best.values())

    def match_exe_name(self, exe_name: str, context: str = "") -> list[MatchHit]:
        if not exe_name:
            return []
        base = os.path.basename(exe_name.strip().strip('"')).lower()
        if is_globally_allowlisted(context or base):
            return []
        hits: list[MatchHit] = []
        for cr in self._by_exe.get(base, ()):
            hits.append(MatchHit(cr, "exact_exe", base, is_generic=False))
        for cr in self._by_generic_exe.get(base, ()):
            hits.append(MatchHit(cr, "generic_exe", base, is_generic=True))
        return self.disambiguate_hits(hits, context or exe_name)

    def match_path(self, full_path: str, check_basename_exe: bool = True) -> list[MatchHit]:
        if not full_path or is_globally_allowlisted(full_path):
            return []
        norm = full_path.replace("/", "\\")
        base = os.path.basename(norm).lower()
        hits: list[MatchHit] = []
        if check_basename_exe and base:
            for cr in self._by_exe.get(base, ()):
                hits.append(MatchHit(cr, "exact_exe", base, is_generic=False))
            for cr in self._by_generic_exe.get(base, ()):
                hits.append(MatchHit(cr, "generic_exe", base, is_generic=True))
        for cr in self.rules:
            for rx in cr.path_re:
                m = rx.search(norm)
                if m:
                    hits.append(MatchHit(cr, "path", m.group(0)))
                    break
            else:
                if base:
                    for rx in cr.name_re:
                        m = rx.search(base)
                        if m:
                            hits.append(MatchHit(cr, "name", m.group(0)))
                            break
        return self.disambiguate_hits(hits, norm)

    def match_basename(self, name: str, full_context: str = "") -> list[MatchHit]:
        """Casa apenas contra o basename (evita explodir 5.000 filhos de uma pasta já casada)."""
        if not name:
            return []
        low = name.lower()
        has_exact = low in self._by_exe or low in self._by_generic_exe or low in self._by_driver
        # Pré-filtro rápido: evita rodar dezenas de regexes por arquivo em 80k+ arquivos
        if not has_exact and self._basename_prefilter is not None:
            if not self._basename_prefilter.search(name):
                return []
        if is_globally_allowlisted(full_context or name):
            return []
        hits: list[MatchHit] = []
        for cr in self._by_exe.get(low, ()):
            hits.append(MatchHit(cr, "exact_exe", low, is_generic=False))
        for cr in self._by_generic_exe.get(low, ()):
            hits.append(MatchHit(cr, "generic_exe", low, is_generic=True))
        for cr in self._by_driver.get(low, ()):
            hits.append(MatchHit(cr, "driver", low, is_generic=False))
        for cr in self.rules:
            for rx in cr.name_re:
                m = rx.search(name)
                if m:
                    hits.append(MatchHit(cr, "name", m.group(0)))
                    break
            for rx in cr.dll_re:
                m = rx.search(name)
                if m:
                    hits.append(MatchHit(cr, "dll", m.group(0)))
                    break
        return self.disambiguate_hits(hits, full_context or name)

    def match_cmdline(self, cmdline: str) -> list[MatchHit]:
        """Casa linha de comando apenas contra executáveis exatos e caminhos (nunca prosa livre)."""
        if not cmdline or is_globally_allowlisted(cmdline):
            return []
        hits: list[MatchHit] = []
        low = cmdline.lower()
        for exe, crs in self._by_exe.items():
            if exe in low and re.search(rf"(?<![a-z0-9_]){re.escape(exe)}(?![a-z0-9_])", low):
                for cr in crs:
                    hits.append(MatchHit(cr, "exact_exe", exe))
        for cr in self.rules:
            for rx in cr.path_re:
                m = rx.search(cmdline)
                if m:
                    hits.append(MatchHit(cr, "path", m.group(0)))
                    break
        return self.disambiguate_hits(hits, cmdline)

    def match_text(self, text: str) -> list[MatchHit]:
        """Casa contra texto livre estruturado (DisplayName, URL, cmdline, MRU, log)."""
        if not text or is_globally_allowlisted(text):
            return []
        hits: list[MatchHit] = []
        low = text.lower()
        # Verifica executáveis exatos com fronteira de token
        for exe, crs in self._by_exe.items():
            if exe in low and re.search(rf"(?<![a-z0-9_]){re.escape(exe)}(?![a-z0-9_])", low):
                for cr in crs:
                    hits.append(MatchHit(cr, "exact_exe", exe))
        for cr in self.rules:
            matched = False
            for rx in cr.path_re:
                m = rx.search(text)
                if m:
                    hits.append(MatchHit(cr, "path", m.group(0)))
                    matched = True
                    break
            if matched:
                continue
            for rx in cr.name_re:
                m = rx.search(text)
                if m:
                    hits.append(MatchHit(cr, "name", m.group(0)))
                    matched = True
                    break
            if matched:
                continue
            for rx in cr.domain_re:
                m = rx.search(text)
                if m:
                    hits.append(MatchHit(cr, "domain", m.group(0)))
                    break
        return self.disambiguate_hits(hits, text)

    def match_service(self, svc_name: str, display_name: str = "", image_path: str = "") -> list[MatchHit]:
        ctx = f"{svc_name} {display_name} {image_path}"
        if is_globally_allowlisted(ctx):
            return []
        low_svc = (svc_name or "").lower()
        low_img_base = os.path.basename((image_path or "").strip().strip('"')).lower()
        hits: list[MatchHit] = []
        for cr in self._by_service.get(low_svc, ()):
            hits.append(MatchHit(cr, "service", low_svc))
        for cr in self._by_driver.get(low_img_base, ()):
            hits.append(MatchHit(cr, "driver", low_img_base))
        if image_path:
            hits.extend(self.match_path(image_path))
        if display_name:
            for cr in self.rules:
                for rx in cr.name_re:
                    m = rx.search(display_name)
                    if m:
                        hits.append(MatchHit(cr, "name", m.group(0)))
                        break
        return self.disambiguate_hits(hits, ctx)

    def match_pe_info(self, pe_info: dict[str, str], context: str = "") -> list[MatchHit]:
        if not pe_info:
            return []
        joined = " | ".join(f"{k}={v}" for k, v in pe_info.items() if v)
        if is_globally_allowlisted(joined):
            return []
        hits: list[MatchHit] = []
        orig = (pe_info.get("OriginalFilename") or "").strip().lower()
        if orig:
            for cr in self._by_exe.get(orig, ()):
                hits.append(MatchHit(cr, "pe", f"OriginalFilename={orig}"))
        for cr in self.rules:
            for rx in cr.pe_re:
                m = rx.search(joined)
                if m:
                    hits.append(MatchHit(cr, "pe", m.group(0)))
                    break
        return self.disambiguate_hits(hits, f"{context} {joined}")

    def match_signer(self, subject: str, context: str = "") -> list[MatchHit]:
        if not subject or is_globally_allowlisted(subject):
            return []
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.signer_re:
                m = rx.search(subject)
                if m:
                    hits.append(MatchHit(cr, "signer", m.group(0)))
                    break
        return self.disambiguate_hits(hits, f"{context} {subject}")

    def match_window(self, title: str, class_name: str) -> list[MatchHit]:
        combined = f"{title} || {class_name}".strip()
        if not combined or is_globally_allowlisted(combined):
            return []
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.window_re:
                m = rx.search(combined)
                if m:
                    hits.append(MatchHit(cr, "window", m.group(0)))
                    break
        return self.disambiguate_hits(hits, combined)

    def match_dll(self, dll_path: str) -> list[MatchHit]:
        if not dll_path or is_globally_allowlisted(dll_path):
            return []
        base = os.path.basename(dll_path)
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.dll_re:
                m = rx.search(base)
                if m:
                    hits.append(MatchHit(cr, "dll", m.group(0)))
                    break
        return self.disambiguate_hits(hits, dll_path)

    def match_dos_device(self, dev_name: str) -> list[MatchHit]:
        if not dev_name:
            return []
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.dos_devices_re:
                m = rx.search(dev_name)
                if m:
                    hits.append(MatchHit(cr, "dos_device", m.group(0)))
                    break
        return self.disambiguate_hits(hits, dev_name)

    def match_named_pipe(self, pipe_name: str) -> list[MatchHit]:
        if not pipe_name:
            return []
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.named_pipes_re:
                m = rx.search(pipe_name)
                if m:
                    hits.append(MatchHit(cr, "named_pipe", m.group(0)))
                    break
        return self.disambiguate_hits(hits, pipe_name)

    def match_domain(self, domain: str) -> list[MatchHit]:
        if not domain or is_globally_allowlisted(domain):
            return []
        hits: list[MatchHit] = []
        for cr in self.rules:
            for rx in cr.domain_re:
                m = rx.search(domain)
                if m:
                    hits.append(MatchHit(cr, "domain", m.group(0)))
                    break
        return self.disambiguate_hits(hits, domain)

    def match_port(self, port: int) -> list[CompiledRule]:
        return list(self._by_port.get(port, ()))
