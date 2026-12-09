"""Coletor [3]: Portas ADB/Frida/scrcpy, adaptadores virtuais/MAC, hosts, DNS e Firewall."""

from __future__ import annotations

import os
import winreg

from ..models import (
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    CollectorStatus,
    DOMAIN_BYPASS_FF,
    DOMAIN_CONTEXTUAL,
    Finding,
    STATE_OK,
)
from ..signatures.emulators import VIRTUAL_MAC_OUIS
from ..signatures.freefire import SUSPICIOUS_HOSTS_DOMAINS
from ..win32_api import list_dns_cache, list_network_adapters, list_tcp_listeners
from . import BaseCollector, ScanContext

KNOWN_PORTS_DESC: dict[int, str] = {
    5037: "Servidor ADB",
    5554: "Android Studio AVD / ADB",
    5555: "ADB padrão / BlueStacks / LDPlayer / SmartGaGa / GameLoop",
    5556: "AVD console",
    5557: "LDPlayer ADB",
    5565: "BlueStacks instância 2",
    5575: "BlueStacks instância 3",
    5585: "BlueStacks instância 4",
    5655: "SmartGaGa ADB",
    6520: "Google Play Games Developer Emulator",
    7555: "MuMu Player 6 ADB",
    16384: "MuMu Player 12 ADB",
    16416: "MuMu Player 12 instância 2",
    21503: "MEmu Play ADB",
    21513: "MEmu Play instância 2",
    21523: "MEmu Play instância 3",
    27042: "Frida-server (hooking/injeção)",
    27043: "Frida-server cluster",
    27183: "scrcpy espelhamento Android",
    58526: "Windows Subsystem for Android (WSA)",
    62001: "NoxPlayer ADB",
    62025: "NoxPlayer instância 2",
    62026: "NoxPlayer instância 3",
}


class NetworkAdbCollector(BaseCollector):
    name = "network_adb"
    label = "Portas ADB/Frida, rede virtual, hosts, DNS e Firewall"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0

        # 1. Portas TCP em LISTEN
        for conn in list_tcp_listeners():
            checked += 1
            port = conn["port"]
            ctx.listening_ports.add(port)
            if port not in KNOWN_PORTS_DESC:
                continue
            pid = conn["pid"]
            owner = ctx.pid_to_name.get(pid, f"PID {pid}")
            matched_rules = ctx.signatures.match_port(port)
            if port == 5555:
                # 5555 é compartilhada — atribui pelo processo dono se possível
                owner_hits = ctx.signatures.match_exe_name(owner)
                if owner_hits:
                    target = owner_hits[0].rule.name
                    domain = owner_hits[0].rule.domain
                else:
                    target = "ADB (Android Debug Bridge)"
                    domain = DOMAIN_CONTEXTUAL
                findings.append(
                    Finding(
                        target=target,
                        domain=domain,
                        collector=self.name,
                        category="porta_adb",
                        detail=f"TCP {conn['ip']}:{port} LISTEN ({KNOWN_PORTS_DESC[port]}) processo={owner} (PID {pid})",
                        weight=6 if domain != DOMAIN_CONTEXTUAL else 4,
                        confidence=CONF_HIGH if domain != DOMAIN_CONTEXTUAL else CONF_MEDIUM,
                        dedup_key=f"port:{port}:{pid}",
                        active_now=(domain != DOMAIN_CONTEXTUAL),
                    )
                )
            elif len(matched_rules) == 1:
                cr = matched_rules[0]
                findings.append(
                    Finding(
                        target=cr.name,
                        domain=cr.domain,
                        collector=self.name,
                        category="porta_ativa",
                        detail=f"TCP {conn['ip']}:{port} LISTEN ({KNOWN_PORTS_DESC[port]}) processo={owner} (PID {pid})",
                        weight=8 if cr.domain != DOMAIN_CONTEXTUAL else 3,
                        confidence=CONF_HIGH if cr.domain != DOMAIN_CONTEXTUAL else CONF_INFO,
                        dedup_key=f"port:{cr.name}:{port}",
                        active_now=(cr.domain != DOMAIN_CONTEXTUAL),
                    )
                )
            else:
                findings.append(
                    Finding(
                        target="ADB (Android Debug Bridge)",
                        domain=DOMAIN_CONTEXTUAL,
                        collector=self.name,
                        category="porta_adb",
                        detail=f"TCP {conn['ip']}:{port} LISTEN ({KNOWN_PORTS_DESC[port]}) processo={owner} (PID {pid})",
                        weight=4,
                        confidence=CONF_MEDIUM,
                        dedup_key=f"port:{port}:{pid}",
                    )
                )

        # 2. Adaptadores de rede virtuais e MAC OUIs
        for nic in list_network_adapters():
            checked += 1
            desc = f"{nic['name']} — {nic['description']}"
            hits = ctx.signatures.match_text(desc)
            for h in hits:
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category="adaptador_rede",
                        detail=f"Adaptador: {desc} MAC={nic['mac'] or '-'}",
                        weight=5 if h.rule.domain != DOMAIN_CONTEXTUAL else 2,
                        confidence=CONF_MEDIUM if h.rule.domain != DOMAIN_CONTEXTUAL else CONF_INFO,
                        dedup_key=f"nic:{h.rule.name}:{nic['name'].lower()}",
                    )
                )
            mac = nic["mac"]
            if len(mac) >= 8 and not hits:
                oui = mac[:8].upper()
                vendor = VIRTUAL_MAC_OUIS.get(oui)
                if vendor:
                    findings.append(
                        Finding(
                            target=f"Adaptador Virtual ({vendor})",
                            domain=DOMAIN_CONTEXTUAL,
                            collector=self.name,
                            category="mac_virtual",
                            detail=f"Adaptador '{nic['name']}' ({nic['description']}) possui MAC virtual {mac} ({vendor})",
                            weight=2,
                            confidence=CONF_INFO,
                            dedup_key=f"mac:{mac}",
                        )
                    )

        # 3. Arquivo hosts (C:\Windows\System32\drivers\etc\hosts)
        hosts_path = os.path.join(
            os.environ.get("WINDIR", r"C:\Windows"),
            "System32", "drivers", "etc", "hosts",
        )
        if os.path.isfile(hosts_path):
            try:
                with open(hosts_path, "r", encoding="utf-8", errors="replace") as f:
                    for raw_line in f:
                        checked += 1
                        line = raw_line.split("#", 1)[0].strip()
                        if not line:
                            continue
                        parts = line.split()
                        if len(parts) < 2:
                            continue
                        ip = parts[0]
                        for host in parts[1:]:
                            low_h = host.lower()
                            if ctx.config.profile == "freefire" and any(sd in low_h for sd in SUSPICIOUS_HOSTS_DOMAINS):
                                findings.append(
                                    Finding(
                                        target="Bypass de Emulador (Free Fire / Battle Royale)",
                                        domain=DOMAIN_BYPASS_FF,
                                        collector=self.name,
                                        category="hosts_bloqueio",
                                        detail=f"Redirecionamento/bloqueio suspeito em hosts: {ip} -> {host}",
                                        weight=12,
                                        confidence=CONF_HIGH,
                                        dedup_key=f"hosts:{low_h}",
                                        path=hosts_path,
                                    )
                                )
                            else:
                                for dh in ctx.signatures.match_domain(low_h):
                                    findings.append(
                                        Finding(
                                            target=dh.rule.name,
                                            domain=dh.rule.domain,
                                            collector=self.name,
                                            category="hosts_entrada",
                                            detail=f"Entrada em hosts: {ip} -> {host}",
                                            weight=6,
                                            confidence=CONF_MEDIUM,
                                            dedup_key=f"hosts:{dh.rule.name}:{low_h}",
                                            path=hosts_path,
                                        )
                                    )
            except OSError:
                pass

        # 4. Cache DNS local (dnsapi.dll — independente de idioma)
        for dom in list_dns_cache():
            checked += 1
            for dh in ctx.signatures.match_domain(dom):
                findings.append(
                    Finding(
                        target=dh.rule.name,
                        domain=dh.rule.domain,
                        collector=self.name,
                        category="dns_cache",
                        detail=f"Domínio recente no cache DNS: {dom}",
                        weight=5,
                        confidence=CONF_MEDIUM,
                        dedup_key=f"dns:{dh.rule.name}:{dom.lower()}",
                    )
                )

        # 5. Regras de Firewall do Windows (persistem após desinstalação!)
        fw_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, fw_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as k:
                i = 0
                while True:
                    try:
                        vname, vdata, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    checked += 1
                    if not isinstance(vdata, str):
                        continue
                    fields: dict[str, str] = {}
                    for seg in vdata.split("|"):
                        if "=" in seg:
                            fk, fv = seg.split("=", 1)
                            fields[fk] = fv
                    app = fields.get("App", "")
                    rname = fields.get("Name", "")
                    if ctx.is_self(path=app):
                        continue
                    hits = []
                    if app:
                        hits.extend(ctx.signatures.match_path(app))
                    if rname and not rname.startswith("@"):
                        hits.extend(ctx.signatures.match_text(rname))
                    hits = ctx.signatures.disambiguate_hits(hits, f"{app} {rname}")
                    for h in hits:
                        if h.is_generic and not app:
                            continue
                        exists = bool(app and os.path.exists(os.path.expandvars(app)))
                        st = "existe" if exists else ("apagado/desinstalado" if app else "-")
                        findings.append(
                            Finding(
                                target=h.rule.name,
                                domain=h.rule.domain,
                                collector=self.name,
                                category="firewall_rule",
                                detail=f"Regra Firewall '{rname or vname}' -> App={app or '-'} ({st}, Action={fields.get('Action', '-')})",
                                weight=7 if not h.is_generic else 2,
                                confidence=CONF_HIGH if (app and not h.is_generic) else CONF_MEDIUM,
                                dedup_key=f"fw:{h.rule.name}:{(app or rname).lower()}",
                                path=app or None,
                                is_generic=h.is_generic,
                            )
                        )
        except OSError:
            pass

        return findings, self.make_status(
            state=STATE_OK,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} sockets, adaptadores, entradas hosts/DNS e regras de Firewall analisados",
        )
