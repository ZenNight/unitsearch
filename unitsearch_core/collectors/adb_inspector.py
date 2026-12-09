"""Coletor [4]: Inspeção ADB estritamente somente leitura via protocolo TCP socket puro.

NUNCA inicia daemon adb.exe — só conecta em 127.0.0.1:5037 se já estiver escutando.
"""

from __future__ import annotations

import socket
from typing import Optional

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_BYPASS_FF,
    DOMAIN_CHEAT,
    DOMAIN_CONTEXTUAL,
    DOMAIN_EMULATOR,
    Finding,
    STATE_OK,
    STATE_SKIPPED,
)
from ..signatures.freefire import BATTLE_ROYALE_PACKAGES, COMMON_EMULATOR_SPOOF_MODELS
from . import BaseCollector, ScanContext


def _adb_query(cmd: str, serial: Optional[str] = None, timeout: float = 1.5, max_bytes: int = 262144) -> Optional[str]:
    """Envia comando ao servidor ADB local (127.0.0.1:5037) usando o protocolo oficial de 4 hex digits."""
    try:
        with socket.create_connection(("127.0.0.1", 5037), timeout=timeout) as sock:
            sock.settimeout(timeout)

            def _send(payload: str) -> bool:
                raw = payload.encode("utf-8")
                hdr = f"{len(raw):04x}".encode("ascii")
                sock.sendall(hdr + raw)
                status = _recv_exact(sock, 4)
                return status == b"OKAY"

            if serial:
                if not _send(f"host:transport:{serial}"):
                    return None
                if not _send(f"shell:{cmd}"):
                    return None
                chunks: list[bytes] = []
                total = 0
                while total < max_bytes:
                    try:
                        b = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not b:
                        break
                    chunks.append(b)
                    total += len(b)
                return b"".join(chunks).decode("utf-8", errors="replace")
            else:
                if not _send(cmd):
                    return None
                len_hex = _recv_exact(sock, 4)
                if not len_hex:
                    return None
                length = int(len_hex.decode("ascii"), 16)
                if length <= 0 or length > max_bytes:
                    return ""
                body = _recv_exact(sock, length)
                return body.decode("utf-8", errors="replace") if body else ""
    except (OSError, ValueError):
        return None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class AdbInspectorCollector(BaseCollector):
    name = "adb_inspector"
    label = "Inspeção ADB somente leitura (dispositivos/APKs)"
    requires_admin = False

    def should_run(self, ctx: ScanContext) -> tuple[bool, str]:
        if not ctx.config.enable_adb:
            return False, "Desativado por --sem-adb"
        if 5037 not in ctx.listening_ports:
            return False, "Servidor ADB (porta 5037) não está ativo"
        return True, ""

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        raw_devs = _adb_query("host:devices-l")
        if raw_devs is None:
            return findings, self.make_status(
                state=STATE_SKIPPED,
                message="Porta 5037 não respondeu ao protocolo ADB",
            )

        devices: list[tuple[str, str]] = []
        for line in raw_devs.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) >= 2 and parts[1] == "device":
                devices.append((parts[0], parts[2] if len(parts) > 2 else ""))

        if not devices:
            return findings, self.make_status(
                state=STATE_OK,
                items_checked=0,
                message="Servidor ADB ativo, mas nenhum dispositivo online autorizado",
            )

        # Mapa rápido de android_packages suspeitos a partir das assinaturas
        pkg_to_rule = {}
        for cr in ctx.signatures.rules:
            for pkg in cr.android_packages:
                pkg_to_rule[pkg] = cr

        adb_summary: list[dict[str, object]] = []
        checked = 0

        for serial, meta in devices[:8]:
            checked += 1
            is_emu_serial = serial.startswith(("emulator-", "127.0.0.1:", "localhost:"))
            props_raw = _adb_query(
                "getprop ro.product.model; echo '|||'; "
                "getprop ro.product.manufacturer; echo '|||'; "
                "getprop ro.build.fingerprint; echo '|||'; "
                "getprop ro.kernel.qemu; echo '|||'; "
                "getprop ro.hardware; echo '|||'; "
                "which su 2>/dev/null",
                serial=serial,
                timeout=2.0,
            ) or ""
            p_parts = [x.strip() for x in props_raw.split("|||")]
            model = p_parts[0] if len(p_parts) > 0 else ""
            manuf = p_parts[1] if len(p_parts) > 1 else ""
            fp = p_parts[2] if len(p_parts) > 2 else ""
            qemu = p_parts[3] if len(p_parts) > 3 else ""
            hw = p_parts[4] if len(p_parts) > 4 else ""
            su_path = p_parts[5] if len(p_parts) > 5 else ""

            emu_indicators = (
                is_emu_serial
                or qemu == "1"
                or any(k in hw.lower() for k in ("ranchu", "goldfish", "vbox", "ttvm", "nox", "bst", "intel", "android_x86"))
                or any(k in fp.lower() for k in ("generic", "vbox", "ttvm", "sdk_gphone", "x86"))
            )

            dev_rec = {
                "serial": serial,
                "model": model,
                "manufacturer": manuf,
                "hardware": hw,
                "is_emulator": emu_indicators,
                "rooted_su": bool(su_path),
                "games": [],
                "suspicious_packages": [],
            }

            if emu_indicators:
                findings.append(
                    Finding(
                        target="Emulador Android (via ADB)",
                        domain=DOMAIN_EMULATOR,
                        collector=self.name,
                        category="adb_emulador_conectado",
                        detail=f"Dispositivo ADB '{serial}' identificado como emulador (modelo='{manuf} {model}', hw='{hw}', qemu='{qemu}', root_su={bool(su_path)})",
                        weight=14,
                        confidence=CONF_DEFINITIVE,
                        dedup_key=f"adb_emu:{serial}",
                        active_now=True,
                    )
                )
                if model.lower() in COMMON_EMULATOR_SPOOF_MODELS:
                    findings.append(
                        Finding(
                            target="Spoof de Modelo em Emulador",
                            domain=DOMAIN_BYPASS_FF,
                            collector=self.name,
                            category="adb_spoof_modelo",
                            detail=f"Emulador '{serial}' reporta perfil de celular popular de spoof: {manuf} {model} (fingerprint={fp[:120]})",
                            weight=6,
                            confidence=CONF_MEDIUM,
                            dedup_key=f"adb_spoof:{serial}:{model.lower()}",
                            active_now=True,
                        )
                    )
            else:
                findings.append(
                    Finding(
                        target="ADB (Android Debug Bridge)",
                        domain=DOMAIN_CONTEXTUAL,
                        collector=self.name,
                        category="adb_dispositivo_fisico",
                        detail=f"Dispositivo Android conectado via ADB: {serial} ({manuf} {model}, meta='{meta}')",
                        weight=2,
                        confidence=CONF_INFO,
                        dedup_key=f"adb_dev:{serial}",
                    )
                )

            if su_path and emu_indicators:
                findings.append(
                    Finding(
                        target="Emulador Android com Root (su)",
                        domain=DOMAIN_BYPASS_FF,
                        collector=self.name,
                        category="adb_root",
                        detail=f"Binário 'su' presente em '{serial}': {su_path}",
                        weight=8,
                        confidence=CONF_HIGH,
                        dedup_key=f"adb_su:{serial}",
                        active_now=True,
                    )
                )

            # Lista pacotes de terceiros instalados (pm list packages -3)
            pkgs_raw = _adb_query("pm list packages -3", serial=serial, timeout=2.5) or ""
            for line in pkgs_raw.splitlines():
                line = line.strip()
                if not line.startswith("package:"):
                    continue
                pkg = line[8:].strip().lower()
                checked += 1
                if pkg in BATTLE_ROYALE_PACKAGES:
                    gname = BATTLE_ROYALE_PACKAGES[pkg]
                    dev_rec["games"].append(f"{gname} ({pkg})")
                    if emu_indicators:
                        findings.append(
                            Finding(
                                target="Artefato Free Fire / Battle Royale (APK / OBB / Libs)",
                                domain=DOMAIN_BYPASS_FF,
                                collector=self.name,
                                category="adb_jogo_instalado",
                                detail=f"Jogo '{gname}' ({pkg}) instalado dentro do emulador '{serial}'",
                                weight=10,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"adb_game:{serial}:{pkg}",
                                active_now=True,
                            )
                        )
                if pkg in pkg_to_rule:
                    cr = pkg_to_rule[pkg]
                    if pkg not in BATTLE_ROYALE_PACKAGES:
                        dev_rec["suspicious_packages"].append(pkg)
                        findings.append(
                            Finding(
                                target=cr.name,
                                domain=cr.domain,
                                collector=self.name,
                                category="adb_apk_suspeito",
                                detail=f"Pacote suspeito '{pkg}' instalado no dispositivo ADB '{serial}'",
                                weight=15,
                                confidence=CONF_DEFINITIVE,
                                dedup_key=f"adb_pkg:{serial}:{pkg}",
                                active_now=True,
                            )
                        )
                elif any(tok in pkg for tok in ("gameguardian", "ffh4x", "modmenu", "aimbot", "inject", "frida", "xposed", "bypass")):
                    dev_rec["suspicious_packages"].append(pkg)
                    findings.append(
                        Finding(
                            target="Ferramenta Android Suspeita (GameGuardian / Magisk / LSPosed / Lucky Patcher)",
                            domain=DOMAIN_CHEAT,
                            collector=self.name,
                            category="adb_apk_heuristica",
                            detail=f"Pacote com nome suspeito '{pkg}' instalado em '{serial}'",
                            weight=12,
                            confidence=CONF_HIGH,
                            dedup_key=f"adb_pkg_h:{serial}:{pkg}",
                            active_now=True,
                        )
                    )

            adb_summary.append(dev_rec)

        ctx.internals_summary["adb_devices"] = adb_summary
        return findings, self.make_status(
            state=STATE_OK,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{len(devices)} dispositivo(s) ADB inspecionado(s) ({checked} itens)",
        )
