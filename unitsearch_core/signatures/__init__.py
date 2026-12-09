"""Carregamento e compilação do banco de assinaturas (+ suporte a --assinaturas-extra JSON)."""

from __future__ import annotations

import json
from typing import Optional

from ..models import CONF_HIGH, DOMAIN_CHEAT
from .cheats import CHEAT_AND_MACRO_RULES
from .emulators import EMULATOR_RULES
from .freefire import FREEFIRE_RULES
from .schema import CompiledRule, SignatureDatabase, SignatureRule, compile_rule


def _load_extra_signatures(path: str) -> tuple[list[SignatureRule], dict[str, dict[str, str]]]:
    """Carrega regras e hashes SHA-256 adicionais de um arquivo JSON externo.

    Formato esperado:
    {
      "hashes": {
        "<sha256_hex>": {"target": "Painel X", "domain": "cheat_injetor", "note": "v3.2"}
      },
      "rules": [
        {
          "name": "Meu Alvo",
          "domain": "cheat_injetor",
          "exact_exes": ["loader_x.exe"],
          "name_regexes": ["\\bpainel_x\\b"],
          "path_regexes": [],
          "services": [],
          "registry_keys": []
        }
      ]
    }
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    extra_rules: list[SignatureRule] = []
    extra_hashes: dict[str, dict[str, str]] = {}

    if isinstance(data, dict):
        hashes = data.get("hashes") or {}
        if isinstance(hashes, dict):
            for h, meta in hashes.items():
                clean_h = str(h).strip().lower()
                if len(clean_h) == 64:
                    if isinstance(meta, str):
                        extra_hashes[clean_h] = {"target": meta, "domain": DOMAIN_CHEAT, "note": ""}
                    elif isinstance(meta, dict):
                        extra_hashes[clean_h] = {
                            "target": str(meta.get("target") or "Hash Customizado"),
                            "domain": str(meta.get("domain") or DOMAIN_CHEAT),
                            "note": str(meta.get("note") or ""),
                        }
        for item in data.get("rules") or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            extra_rules.append(
                SignatureRule(
                    name=str(item["name"]),
                    domain=str(item.get("domain") or DOMAIN_CHEAT),
                    exact_exes=tuple(str(x) for x in item.get("exact_exes") or ()),
                    generic_exes=tuple(str(x) for x in item.get("generic_exes") or ()),
                    services=tuple(str(x) for x in item.get("services") or ()),
                    driver_files=tuple(str(x) for x in item.get("driver_files") or ()),
                    dos_devices=tuple(str(x) for x in item.get("dos_devices") or ()),
                    named_pipes=tuple(str(x) for x in item.get("named_pipes") or ()),
                    registry_keys=tuple(str(x) for x in item.get("registry_keys") or ()),
                    path_regexes=tuple(str(x) for x in item.get("path_regexes") or ()),
                    name_regexes=tuple(str(x) for x in item.get("name_regexes") or ()),
                    pe_regexes=tuple(str(x) for x in item.get("pe_regexes") or ()),
                    signer_regexes=tuple(str(x) for x in item.get("signer_regexes") or ()),
                    window_regexes=tuple(str(x) for x in item.get("window_regexes") or ()),
                    dll_regexes=tuple(str(x) for x in item.get("dll_regexes") or ()),
                    domain_regexes=tuple(str(x) for x in item.get("domain_regexes") or ()),
                    android_packages=tuple(str(x) for x in item.get("android_packages") or ()),
                    adb_ports=tuple(int(x) for x in item.get("adb_ports") or ()),
                    base_confidence=str(item.get("base_confidence") or CONF_HIGH),
                    description=str(item.get("description") or "Assinatura customizada externa."),
                )
            )
    return extra_rules, extra_hashes


def load_signatures(profile: str = "freefire", extra_path: Optional[str] = None) -> SignatureDatabase:
    """Compila e retorna o banco de assinaturas para o perfil selecionado."""
    raw_rules: list[SignatureRule] = list(EMULATOR_RULES) + list(CHEAT_AND_MACRO_RULES)
    if profile == "freefire":
        raw_rules.extend(FREEFIRE_RULES)

    known_hashes: dict[str, dict[str, str]] = {}
    if extra_path:
        ext_rules, ext_hashes = _load_extra_signatures(extra_path)
        raw_rules.extend(ext_rules)
        known_hashes.update(ext_hashes)

    compiled: list[CompiledRule] = [compile_rule(r) for r in raw_rules]
    return SignatureDatabase(profile=profile, rules=compiled, known_hashes=known_hashes)
