"""
Detector de emuladores Android para Windows.
Varre processos, serviços, drivers, registro, pastas de instalação,
arquivos temporários, atalhos, Prefetch e arquivos ocultos.

Uso (rode como Administrador para cobertura total):
    pip install psutil
    python detector_emuladores.py            # varredura padrão
    python detector_emuladores.py --profundo # varre todos os discos
    python detector_emuladores.py --json relatorio.json
"""

import argparse
import json
import os
import string
import sys
import time
from datetime import datetime

try:
    import psutil
except ImportError:
    sys.exit("Instale o psutil:  pip install psutil")

if os.name != "nt":
    sys.exit("Este detector foi feito para Windows.")

import winreg

# ---------------------------------------------------------------------------
# ASSINATURAS: nomes de processo, serviços/drivers, chaves de registro e
# palavras que aparecem em nomes de pastas/arquivos de cada emulador.
# ---------------------------------------------------------------------------
ASSINATURAS = {
    "BlueStacks": {
        "processos": ["hd-player.exe", "hd-frontend.exe", "bluestacks.exe",
                      "bstkdrv", "hd-agent.exe", "bluestacksservices.exe",
                      "hd-multiinstancemanager.exe", "bstksvc.exe"],
        "servicos": ["bstkdrv", "bstkdrv_nxt", "bluestacksdrv", "bstHdAndroidSvc",
                     "bsthdlogrotatorsvc", "bluestacks"],
        "registro": [r"SOFTWARE\BlueStacks", r"SOFTWARE\BlueStacks_nxt",
                     r"SOFTWARE\BlueStacks_msi2", r"SOFTWARE\BlueStacks_msi5"],
        "palavras": ["bluestacks", "bstk", "hd-player"],
    },
    "MSI App Player": {
        "processos": ["hd-player.exe", "msiappplayer.exe"],
        "servicos": ["bstkdrv_msi2", "bstkdrv_msi5"],
        "registro": [r"SOFTWARE\BlueStacks_msi2", r"SOFTWARE\BlueStacks_msi5",
                     r"SOFTWARE\MSI\App Player"],
        "palavras": ["msi app player", "msiappplayer", "bluestacks_msi"],
    },
    "LDPlayer": {
        "processos": ["dnplayer.exe", "ldplayer.exe", "ldvboxheadless.exe",
                      "ldmultiplayer.exe", "dnmultiplayer.exe", "ld9boxheadless.exe",
                      "ldconsole.exe"],
        "servicos": ["ld9boxdrv", "ldvboxdrv", "ldvboxsup", "ld9boxsup"],
        "registro": [r"SOFTWARE\XuanZhi", r"SOFTWARE\ChangZhi", r"SOFTWARE\LDPlayer",
                     r"SOFTWARE\leidian"],
        "palavras": ["ldplayer", "leidian", "dnplayer", "xuanzhi", "changzhi"],
    },
    "NoxPlayer": {
        "processos": ["nox.exe", "noxvmhandle.exe", "noxvmsvc.exe",
                      "multiplayermanager.exe", "noxpack.exe", "nox_adb.exe"],
        "servicos": ["noxvmsvc", "noxdrv"],
        "registro": [r"SOFTWARE\BigNox", r"SOFTWARE\Duodian"],
        "palavras": ["bignox", "noxplayer", "noxvm", "nox_"],
    },
    "MEmu": {
        "processos": ["memu.exe", "memuheadless.exe", "memuconsole.exe",
                      "memusvc.exe", "memuconsole.exe"],
        "servicos": ["memusvc", "memudrv", "memunetadp"],
        "registro": [r"SOFTWARE\Microvirt", r"SOFTWARE\MEmu"],
        "palavras": ["microvirt", "memu"],
    },
    "GameLoop (Tencent)": {
        "processos": ["aow_exe.exe", "appmarket.exe", "androidemulator.exe",
                      "androidemulatoren.exe", "androidemulatorex.exe",
                      "gameloop.exe", "tbsguard.exe", "qemu-system-x86_64.exe"],
        "servicos": ["aow_drv", "tbsguard", "qemu"],
        "registro": [r"SOFTWARE\Tencent\MobileGamePC", r"SOFTWARE\Txgameassistant",
                     r"SOFTWARE\Tencent\Gameloop"],
        "palavras": ["gameloop", "txgameassistant", "mobilegamepc", "tencent gaming buddy"],
    },
    "MuMu Player (NetEase)": {
        "processos": ["mumuplayer.exe", "nemuplayer.exe", "nemuheadless.exe",
                      "mumuvmmheadless.exe", "mumumultiplayer.exe", "nemusvc.exe"],
        "servicos": ["nemusvc", "nemudrv", "mumudrv"],
        "registro": [r"SOFTWARE\NetEase\MuMuPlayer", r"SOFTWARE\Netease\MuMu Player 12",
                     r"SOFTWARE\MuMu"],
        "palavras": ["mumu", "nemu", "netease"],
    },
    "Android Studio Emulator (AVD)": {
        "processos": ["emulator.exe", "qemu-system-x86_64.exe",
                      "qemu-system-i386.exe", "emulator-check.exe"],
        "servicos": ["intelhaxm", "aehd", "gvm"],
        "registro": [r"SOFTWARE\Android Studio"],
        "palavras": [".android\\avd", "android\\sdk\\emulator"],
    },
    "Windows Subsystem for Android": {
        "processos": ["wsaclient.exe", "wsaservice.exe"],
        "servicos": ["wsaservice"],
        "registro": [],
        "palavras": ["windowssubsystemforandroid"],
    },
    "Genymotion": {
        "processos": ["genymotion.exe", "player.exe", "genymotion-shell.exe"],
        "servicos": [],
        "registro": [r"SOFTWARE\Genymobile"],
        "palavras": ["genymotion", "genymobile"],
    },
    "Google Play Games (PC)": {
        "processos": ["crosvm.exe", "service.exe"],
        "servicos": [],
        "registro": [r"SOFTWARE\Google\Play Games"],
        "palavras": ["google\\play games"],
    },
    "VirtualBox (base de vários emuladores)": {
        "processos": ["vboxheadless.exe", "vboxsvc.exe", "virtualbox.exe"],
        "servicos": ["vboxdrv", "vboxsup", "vboxnetadp", "vboxnetlwf", "vboxusbmon"],
        "registro": [r"SOFTWARE\Oracle\VirtualBox"],
        "palavras": ["virtualbox"],
    },
}

# Processos genéricos (ex.: "player.exe") só contam junto com outra evidência
GENERICOS = {"player.exe", "service.exe", "qemu-system-x86_64.exe"}

ACHADOS = []


def registrar(emulador, categoria, detalhe, peso):
    ACHADOS.append({"emulador": emulador, "categoria": categoria,
                    "detalhe": str(detalhe), "peso": peso})


# ---------------------------------------------------------------------------
# 1. PROCESSOS EM EXECUÇÃO (inclui caminho, linha de comando e DLLs)
# ---------------------------------------------------------------------------
def varrer_processos():
    print("[1/8] Processos em execução...")
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            nome = (p.info["name"] or "").lower()
            exe = (p.info["exe"] or "").lower()
            cmd = " ".join(p.info["cmdline"] or []).lower()
            for emu, a in ASSINATURAS.items():
                if nome in a["processos"]:
                    peso = 1 if nome in GENERICOS else 5
                    registrar(emu, "processo", f"{nome} (PID {p.info['pid']}) {exe}", peso)
                elif any(w in exe or w in cmd for w in a["palavras"]):
                    registrar(emu, "processo_caminho", f"{nome} -> {exe}", 4)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


# ---------------------------------------------------------------------------
# 2. SERVIÇOS E DRIVERS DE KERNEL (mesmo parados)
# ---------------------------------------------------------------------------
def varrer_servicos():
    print("[2/8] Serviços e drivers...")
    try:
        servicos = list(psutil.win_service_iter())
    except Exception:
        servicos = []
    nomes_serv = {}
    for s in servicos:
        try:
            nomes_serv[s.name().lower()] = s.display_name()
        except Exception:
            pass

    # Drivers ficam em HKLM\SYSTEM\CurrentControlSet\Services
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services") as k:
            i = 0
            while True:
                try:
                    nome = winreg.EnumKey(k, i).lower()
                    nomes_serv.setdefault(nome, nome)
                    i += 1
                except OSError:
                    break
    except OSError:
        pass

    for nome, exibicao in nomes_serv.items():
        texto = f"{nome} {exibicao}".lower()
        for emu, a in ASSINATURAS.items():
            if nome in [x.lower() for x in a["servicos"]]:
                registrar(emu, "servico/driver", f"{nome} ({exibicao})", 5)
            elif any(w in texto for w in a["palavras"]):
                registrar(emu, "servico/driver", f"{nome} ({exibicao})", 3)


# ---------------------------------------------------------------------------
# 3. REGISTRO: chaves conhecidas + programas instalados + desinstalados
# ---------------------------------------------------------------------------
RAIZES = [(winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")]
VISOES = [winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY]


def chave_existe(raiz, caminho, visao):
    try:
        winreg.CloseKey(winreg.OpenKey(raiz, caminho, 0, winreg.KEY_READ | visao))
        return True
    except OSError:
        return False


def varrer_registro():
    print("[3/8] Registro do Windows...")
    for emu, a in ASSINATURAS.items():
        for caminho in a["registro"]:
            for raiz, nome_raiz in RAIZES:
                for visao in VISOES:
                    if chave_existe(raiz, caminho, visao):
                        registrar(emu, "registro", f"{nome_raiz}\\{caminho}", 4)
                        break

    # Lista de programas instalados (Uninstall)
    caminhos_uninst = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"]
    for raiz, nome_raiz in RAIZES:
        for visao in VISOES:
            for base in caminhos_uninst:
                try:
                    with winreg.OpenKey(raiz, base, 0, winreg.KEY_READ | visao) as k:
                        i = 0
                        while True:
                            try:
                                sub = winreg.EnumKey(k, i)
                                i += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(k, sub) as sk:
                                    nome, _ = winreg.QueryValueEx(sk, "DisplayName")
                            except OSError:
                                nome = sub
                            texto = str(nome).lower()
                            for emu, a in ASSINATURAS.items():
                                if any(w in texto for w in a["palavras"]):
                                    registrar(emu, "programa_instalado",
                                              f"{nome_raiz}: {nome}", 5)
                except OSError:
                    continue

    # Rastros de execução: UserAssist / MuiCache / AppCompat (sobrevivem à desinstalação)
    rastros = [
        (winreg.HKEY_CURRENT_USER,
         r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"),
        (winreg.HKEY_CURRENT_USER,
         r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"),
    ]
    for raiz, caminho in rastros:
        try:
            with winreg.OpenKey(raiz, caminho) as k:
                i = 0
                while True:
                    try:
                        nome_valor, _, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    texto = nome_valor.lower()
                    for emu, a in ASSINATURAS.items():
                        if any(w in texto for w in a["palavras"]) or \
                           any(pr in texto for pr in a["processos"] if pr not in GENERICOS):
                            registrar(emu, "rastro_execucao", nome_valor, 4)
        except OSError:
            continue


# ---------------------------------------------------------------------------
# 4. PREFETCH: prova de que o executável já rodou, mesmo se apagado
# ---------------------------------------------------------------------------
def varrer_prefetch():
    print("[4/8] Prefetch (histórico de execução)...")
    pasta = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Prefetch")
    try:
        arquivos = os.listdir(pasta)
    except (PermissionError, FileNotFoundError):
        print("      Sem acesso ao Prefetch (rode como Administrador).")
        return
    for arq in arquivos:
        baixo = arq.lower()
        for emu, a in ASSINATURAS.items():
            hit = any(pr.replace(".exe", "") + ".exe-" in baixo
                      for pr in a["processos"] if pr not in GENERICOS)
            if hit:
                data = datetime.fromtimestamp(os.path.getmtime(os.path.join(pasta, arq)))
                registrar(emu, "prefetch", f"{arq} (última execução ~{data:%d/%m/%Y %H:%M})", 4)


# ---------------------------------------------------------------------------
# 5. PASTAS DE INSTALAÇÃO, DADOS, TEMPORÁRIOS E ATALHOS
# ---------------------------------------------------------------------------
def pastas_alvo():
    env = os.environ
    base = [
        env.get("ProgramFiles"), env.get("ProgramFiles(x86)"), env.get("ProgramData"),
        env.get("LOCALAPPDATA"), env.get("APPDATA"), env.get("TEMP"),
        os.path.join(env.get("WINDIR", r"C:\Windows"), "Temp"),
        os.path.join(env.get("USERPROFILE", ""), "Desktop"),
        os.path.join(env.get("USERPROFILE", ""), "Downloads"),
        os.path.join(env.get("USERPROFILE", ""), ".android"),
        os.path.join(env.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
        os.path.join(env.get("APPDATA", ""), r"Microsoft\Windows\Recent"),
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs",
        r"C:\LDPlayer", r"C:\Program Files\Netease",
    ]
    return [p for p in base if p and os.path.isdir(p)]


def eh_oculto(caminho):
    try:
        attrs = os.stat(caminho).st_file_attributes
        return bool(attrs & (2 | 4))  # FILE_ATTRIBUTE_HIDDEN | SYSTEM
    except (OSError, AttributeError):
        return False


def varrer_arquivos(raizes, profundidade_max, rotulo):
    print(f"[{rotulo}] Arquivos e pastas (inclui ocultos)...")
    todas_palavras = {emu: a["palavras"] +
                      [pr for pr in a["processos"] if pr not in GENERICOS]
                      for emu, a in ASSINATURAS.items()}
    vistos = 0
    for raiz in raizes:
        nivel_raiz = raiz.rstrip("\\").count("\\")
        for atual, dirs, arquivos in os.walk(raiz, onerror=lambda e: None):
            nivel = atual.count("\\") - nivel_raiz
            if nivel >= profundidade_max:
                dirs[:] = []
            # Pula pastas pesadas do sistema que não interessam
            dirs[:] = [d for d in dirs if d.lower() not in
                       {"winsxs", "$recycle.bin", "system volume information",
                        "node_modules", ".git"}]
            for nome in dirs + arquivos:
                vistos += 1
                cheio = os.path.join(atual, nome)
                baixo = cheio.lower()
                for emu, palavras in todas_palavras.items():
                    if any(w in baixo for w in palavras):
                        oculto = " [OCULTO]" if eh_oculto(cheio) else ""
                        cat = "arquivo_oculto" if oculto else "arquivo"
                        registrar(emu, cat, cheio + oculto, 3 if oculto else 2)
                        break
    print(f"      {vistos} itens verificados.")


# ---------------------------------------------------------------------------
# 6. PORTAS ADB ABERTAS (emuladores expõem ADB em portas conhecidas)
# ---------------------------------------------------------------------------
PORTAS_ADB = {
    5555: "ADB genérico / BlueStacks / LDPlayer",
    5554: "Android Studio Emulator",
    62001: "NoxPlayer", 62025: "NoxPlayer",
    21503: "MEmu", 21513: "MEmu",
    7555: "MuMu Player", 16384: "MuMu Player 12",
    5037: "Servidor ADB",
    58526: "Windows Subsystem for Android",
}


def varrer_portas():
    print("[7/8] Portas ADB abertas...")
    try:
        conexoes = psutil.net_connections(kind="tcp")
    except psutil.AccessDenied:
        print("      Sem acesso às conexões (rode como Administrador).")
        return
    for c in conexoes:
        if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port in PORTAS_ADB:
            dono = ""
            try:
                dono = psutil.Process(c.pid).name() if c.pid else ""
            except psutil.Error:
                pass
            registrar("Porta ADB", "rede",
                      f"porta {c.laddr.port} ({PORTAS_ADB[c.laddr.port]}) processo={dono}", 3)


# ---------------------------------------------------------------------------
# 7. VIRTUALIZAÇÃO ATIVA (Hyper V, HAXM, adaptadores de rede virtuais)
# ---------------------------------------------------------------------------
def varrer_rede_virtual():
    print("[8/8] Adaptadores de rede virtuais...")
    for nome in psutil.net_if_addrs():
        baixo = nome.lower()
        for emu, a in ASSINATURAS.items():
            if any(w in baixo for w in a["palavras"]):
                registrar(emu, "adaptador_rede", nome, 3)
        if "virtualbox host-only" in baixo:
            registrar("VirtualBox (base de vários emuladores)", "adaptador_rede", nome, 2)


# ---------------------------------------------------------------------------
# RELATÓRIO
# ---------------------------------------------------------------------------
def todos_discos():
    return [f"{l}:\\" for l in string.ascii_uppercase if os.path.exists(f"{l}:\\")]


def relatorio(caminho_json=None):
    por_emu = {}
    for a in ACHADOS:
        por_emu.setdefault(a["emulador"], []).append(a)

    print("\n" + "=" * 70)
    print(" RESULTADO")
    print("=" * 70)
    if not por_emu:
        print("Nenhum vestígio de emulador encontrado.")
    resumo = []
    for emu, itens in sorted(por_emu.items(),
                             key=lambda x: -sum(i["peso"] for i in x[1])):
        pontos = sum(i["peso"] for i in itens)
        rodando = any(i["categoria"] in ("processo", "processo_caminho") and i["peso"] > 1
                      for i in itens)
        if rodando:
            nivel = "EM EXECUÇÃO AGORA"
        elif pontos >= 8:
            nivel = "INSTALADO / USADO"
        elif pontos >= 3:
            nivel = "VESTÍGIOS"
        else:
            nivel = "FRACO (verificar manualmente)"
        resumo.append({"emulador": emu, "pontos": pontos, "nivel": nivel})
        print(f"\n>> {emu}  |  {nivel}  |  pontuação {pontos}")
        vistos = set()
        for i in itens:
            chave = (i["categoria"], i["detalhe"])
            if chave in vistos:
                continue
            vistos.add(chave)
            print(f"   [{i['categoria']}] {i['detalhe']}")

    if caminho_json:
        with open(caminho_json, "w", encoding="utf-8") as f:
            json.dump({"data": datetime.now().isoformat(),
                       "maquina": os.environ.get("COMPUTERNAME"),
                       "resumo": resumo, "achados": ACHADOS},
                      f, ensure_ascii=False, indent=2)
        print(f"\nRelatório salvo em {caminho_json}")


def main():
    ap = argparse.ArgumentParser(description="Detector de emuladores Android")
    ap.add_argument("--profundo", action="store_true",
                    help="varre todos os discos inteiros (demora)")
    ap.add_argument("--json", help="salva relatório em JSON")
    args = ap.parse_args()

    inicio = time.time()
    varrer_processos()
    varrer_servicos()
    varrer_registro()
    varrer_prefetch()
    varrer_arquivos(pastas_alvo(), 4, "5/8")
    if args.profundo:
        varrer_arquivos(todos_discos(), 8, "6/8 profundo")
    else:
        print("[6/8] Varredura de disco inteiro pulada (use --profundo).")
    varrer_portas()
    varrer_rede_virtual()
    relatorio(args.json)
    print(f"\nConcluído em {time.time() - inicio:.1f}s")


if __name__ == "__main__":
    main()