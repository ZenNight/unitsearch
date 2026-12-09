"""Exportação e verificação de integridade SHA-256 para relatórios JSON v2.0."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..models import ScanReport


def compute_payload_sha256(payload: dict[str, Any]) -> str:
    """Calcula SHA-256 canônico determinístico do payload do relatório."""
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def write_json_report(report: ScanReport, path: str) -> str:
    """Grava o relatório JSON v2.0 garantindo payload_sha256 atualizado."""
    payload = report.to_payload_dict()
    digest = compute_payload_sha256(payload)
    report.payload_sha256 = digest
    out = dict(payload)
    out["payload_sha256"] = digest
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    return digest


def verify_json_report(path: str) -> tuple[bool, str, str, str]:
    """Verifica se um relatório JSON v2.0 foi modificado após a geração.

    Retorna (valido, mensagem, hash_armazenado, hash_calculado).
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"Falha ao ler JSON: {exc}", "", ""

    if not isinstance(data, dict) or "payload_sha256" not in data:
        return False, "Arquivo não contém campo 'payload_sha256' (não é relatório RAWSearcher).", "", ""

    stored = str(data.get("payload_sha256") or "").strip().lower()
    payload = {k: v for k, v in data.items() if k != "payload_sha256"}
    computed = compute_payload_sha256(payload)
    if stored == computed:
        return True, "ÍNTEGRO — o relatório JSON não foi adulterado.", stored, computed
    return False, "ADULTERADO — o hash SHA-256 não confere com o conteúdo do relatório!", stored, computed
