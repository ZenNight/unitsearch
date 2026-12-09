"""Coletor [2]: Serviços SCM, drivers (registro + kernel carregados), DOS devices e named pipes."""

from __future__ import annotations

import os
import winreg

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_MEDIUM,
    CollectorStatus,
    Finding,
    STATE_OK,
    STATE_PARTIAL_NO_ADMIN,
)
from ..utils import normalize_device_path
from ..win32_api import (
    list_dos_devices,
    list_kernel_drivers,
    list_named_pipes,
    list_services,
    verify_authenticode,
)
from . import BaseCollector, ScanContext


class ServicesDriversCollector(BaseCollector):
    name = "services_drivers"
    label = "Serviços, drivers de kernel, dispositivos e named pipes"
    requires_admin = False

    def run(self, ctx: ScanContext) -> tuple[list[Finding], CollectorStatus]:
        findings: list[Finding] = []
        checked = 0
        restricted: list[str] = []

        # 1. SCM (serviços Win32 + drivers)
        scm_map: dict[str, dict[str, str]] = {}
        for svc in list_services():
            nm = svc["name"].lower()
            scm_map[nm] = {
                "name": svc["name"],
                "display_name": svc["display_name"],
                "state": svc["state"],
                "is_driver": str(svc["is_driver"]),
            }
            ctx.services_state_map[nm] = svc["state"]

        # 2. Registro HKLM\SYSTEM\CurrentControlSet\Services (pega ImagePath e drivers parados/órfãos)
        reg_services: dict[str, dict[str, str]] = {}
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    low = sub.lower()
                    disp = ""
                    img = ""
                    start_type = ""
                    try:
                        with winreg.OpenKey(k, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as sk:
                            try:
                                disp = str(winreg.QueryValueEx(sk, "DisplayName")[0])
                            except OSError:
                                pass
                            try:
                                img = str(winreg.QueryValueEx(sk, "ImagePath")[0])
                            except OSError:
                                pass
                            try:
                                start_type = str(winreg.QueryValueEx(sk, "Start")[0])
                            except OSError:
                                pass
                    except OSError:
                        pass
                    reg_services[low] = {
                        "name": sub,
                        "display_name": disp,
                        "image_path": normalize_device_path(img, ctx.device_map),
                        "start": start_type,
                    }
        except OSError:
            restricted.append(r"HKLM\SYSTEM\CurrentControlSet\Services")

        all_keys = set(scm_map.keys()) | set(reg_services.keys())
        for low in all_keys:
            checked += 1
            s_info = scm_map.get(low, {})
            r_info = reg_services.get(low, {})
            orig_name = s_info.get("name") or r_info.get("name") or low
            disp = s_info.get("display_name") or r_info.get("display_name") or ""
            img = r_info.get("image_path") or ""
            state_txt = s_info.get("state") or "REG_ONLY"

            hits = ctx.signatures.match_service(orig_name, disp, img)
            if not hits:
                continue

            for h in hits:
                # Validação estrita para serviços 'keyboard'/'mouse' do driver Interception (evita FP OEM)
                if h.rule.name.startswith("Driver Interception") and low in ("keyboard", "mouse"):
                    img_low = img.lower()
                    if not (img_low.endswith("\\keyboard.sys") or img_low.endswith("\\mouse.sys") or "interception" in img_low):
                        continue
                    signer = verify_authenticode(img) if (img and os.path.isfile(img)) else {}
                    subj = (signer.get("subject") or "").lower()
                    if subj and "microsoft" in subj:
                        continue
                    conf = CONF_DEFINITIVE if ("oblita" in subj or "francisco lopes" in subj) else CONF_HIGH
                    weight = 14 if conf == CONF_DEFINITIVE else 10
                else:
                    running = state_txt == "RUNNING"
                    conf = CONF_DEFINITIVE if h.match_kind in ("service", "driver") else CONF_HIGH
                    weight = 12 if (running and conf == CONF_DEFINITIVE) else (9 if conf == CONF_DEFINITIVE else 6)

                exists_note = ""
                if img and not img.lower().startswith("svchost") and ".sys" in img.lower():
                    clean_p = img.split(" ", 1)[0].strip('"')
                    if os.path.exists(clean_p):
                        exists_note = " [arquivo existe]"
                    else:
                        exists_note = " [órfão/removido]"

                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category="servico_driver",
                        detail=f"{orig_name} ({disp or '-'}) estado={state_txt} img={img or '-'}{exists_note}",
                        weight=weight,
                        confidence=conf,
                        dedup_key=f"svc:{h.rule.name}:{low}",
                        path=img or None,
                        active_now=(state_txt == "RUNNING" and h.rule.domain != "contextual"),
                        extra={"service": orig_name, "state": state_txt, "start_type": r_info.get("start", "")},
                    )
                )

        # 3. Drivers carregados atualmente no kernel (EnumDeviceDrivers)
        k_drivers = list_kernel_drivers()
        for drv in k_drivers:
            checked += 1
            dname = drv["name"]
            dpath = normalize_device_path(drv["path"], ctx.device_map)
            hits = ctx.signatures.match_service(os.path.splitext(dname)[0], dname, dpath)
            for h in hits:
                if h.rule.name.startswith("Driver Interception") and dname.lower() in ("keyboard.sys", "mouse.sys"):
                    signer = verify_authenticode(dpath) if os.path.isfile(dpath) else {}
                    if "microsoft" in (signer.get("subject") or "").lower():
                        continue
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category="driver_kernel_ativo",
                        detail=f"Driver carregado no kernel: {dname} -> {dpath}",
                        weight=14,
                        confidence=CONF_DEFINITIVE,
                        dedup_key=f"kdrv:{h.rule.name}:{dname.lower()}",
                        path=dpath or None,
                        active_now=(h.rule.domain != "contextual"),
                    )
                )

        # 4. Dispositivos simbólicos DOS (\\.\BstkDrv, \\.\LDVBoxDrv, \\.\interception00, ...)
        for dev in list_dos_devices():
            checked += 1
            hits = ctx.signatures.match_dos_device(dev)
            for h in hits:
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category="dos_device",
                        detail=f"Dispositivo de kernel exposto: \\\\.\\{dev}",
                        weight=14,
                        confidence=CONF_DEFINITIVE,
                        dedup_key=f"dosdev:{h.rule.name}:{dev.lower()}",
                        active_now=(h.rule.domain != "contextual"),
                    )
                )

        # 5. Named pipes ativos (\\.\pipe\*)
        for pipe in list_named_pipes():
            checked += 1
            hits = ctx.signatures.match_named_pipe(pipe)
            for h in hits:
                findings.append(
                    Finding(
                        target=h.rule.name,
                        domain=h.rule.domain,
                        collector=self.name,
                        category="named_pipe",
                        detail=f"Named pipe ativo: \\\\.\\pipe\\{pipe}",
                        weight=8,
                        confidence=CONF_MEDIUM,
                        dedup_key=f"pipe:{h.rule.name}:{pipe.lower()}",
                        active_now=(h.rule.domain != "contextual"),
                    )
                )

        state = STATE_PARTIAL_NO_ADMIN if (restricted and not ctx.is_admin) else STATE_OK
        return findings, self.make_status(
            state=state,
            items_checked=checked,
            findings_count=len(findings),
            message=f"{checked} serviços, drivers, devices e pipes analisados",
            restricted_items=restricted,
        )
