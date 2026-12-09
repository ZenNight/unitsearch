"""Assinaturas e constantes do perfil Free Fire / Battle Royale."""

from __future__ import annotations

from ..models import (
    CONF_DEFINITIVE,
    CONF_HIGH,
    CONF_INFO,
    CONF_MEDIUM,
    DOMAIN_BYPASS_FF,
    DOMAIN_CHEAT,
    DOMAIN_CONTEXTUAL,
)
from .schema import SignatureRule

FREEFIRE_RULES: tuple[SignatureRule, ...] = (
    SignatureRule(
        name="BSTweaker (BlueStacks Tweaker / Root / Spoof)",
        domain=DOMAIN_BYPASS_FF,
        exact_exes=("bluestackstweaker.exe", "bstweaker.exe", "bstweaker5.exe", "bstweaker6.exe", "hd-root.exe"),
        path_regexes=(r"(?:^|\\)bstweaker\d*(?:\\|$)", r"(?:^|\\)bluestacks\s*tweaker(?:\\|$)"),
        name_regexes=(r"\bbstweaker\d*\b", r"\bbluestacks\s*tweaker\b", r"\bbesttweaker\b"),
        domain_regexes=(r"(?:^|\.)bstweaker\.tk$",),
        base_confidence=CONF_HIGH,
        description="Ferramenta de root, alteração de GUID/IMEI/AndroidID e spoof de modelo no BlueStacks/MSI.",
    ),
    SignatureRule(
        name="Bypass de Emulador (Free Fire / Battle Royale)",
        domain=DOMAIN_BYPASS_FF,
        name_regexes=(
            r"(?<![a-z0-9])bypass[\s_.-]*(?:emulador|emulator|emu|free[\s_.-]*fire|ff|garena|uid|bluestacks|msi|smartgaga|ldplayer|gameloop|anogs|anticheat|pubg|codm)(?![a-z0-9])",
            r"(?<![a-z0-9])(?:emulador|emulator|free[\s_.-]*fire|garena|bluestacks|msi|smartgaga|gameloop|cerberus|uid)[\s_.-]*bypass(?![a-z0-9])",
            r"(?<![a-z0-9])(?:safe|anti)[\s_.-]*(?:ban|blacklist)[\s_.-]*(?:ff|free[\s_.-]*fire|garena|emu|emulador|pubg)(?![a-z0-9])",
            r"(?<![a-z0-9])cerberus[\s_.-]*(?:bypass|host|mod)(?![a-z0-9])",
            r"(?<![a-z0-9])fake[\s_.-]*mobile[\s_.-]*(?:ff|emu|bypass)(?![a-z0-9])",
        ),
        domain_regexes=(
            r"bypass.*(?:freefire|garena|emulador|gameloop)",
            r"(?:freefire|garena).*bypass",
        ),
        base_confidence=CONF_HIGH,
        description="Indício de bypass de detecção de emulador / UID / blacklist.",
    ),
    SignatureRule(
        name="Painel / Xit / Mod Menu (Free Fire / BR)",
        domain=DOMAIN_CHEAT,
        name_regexes=(
            r"(?<![a-z0-9])(?:xit|xitado|painel|panel|mod[\s_.-]*menu|injector|loader|cheat|hack)[\s_.-]*(?:xit|ff|free[\s_.-]*fire|ffh4x|garena|bluestacks|msi|smartgaga|ldplayer|emulador|hs|capa|aimbot|aimlock|aimfov|vip|external|interno|externo|streamable|bypass)(?![a-z0-9])",
            r"(?<![a-z0-9])(?:ff|free[\s_.-]*fire|bluestacks|msi|smartgaga|garena|external|streamable)[\s_.-]*(?:xit|painel|panel|aimbot|aimlock|aimfov|aimneck|aimhead|hs[\s_.-]*pescoco|hs[\s_.-]*quadril|chams|antena|wallhack|esp|magic[\s_.-]*bullet|no[\s_.-]*recoil|mod[\s_.-]*menu)(?![a-z0-9])",
            r"(?<![a-z0-9])ffh4x(?![a-z0-9])",
            r"(?<![a-z0-9])(?:hs[\s_.-]*(?:pescoco|peito|quadril|100|grudando)|aim[\s_.-]*(?:neck|head|fov|lock|kill)|bala[\s_.-]*magica|chams[\s_.-]*menu|holograma[\s_.-]*ff|antena[\s_.-]*ff)(?![a-z0-9])",
            r"(?<![a-z0-9])(?:skript\.gg|susano|red[\s_.-]*engine|uri[\s_.-]*panel|cuban[\s_.-]*panel|brazil[\s_.-]*cheats)(?![a-z0-9])",
        ),
        base_confidence=CONF_HIGH,
        description="Nome composto fortemente associado a painel/xit/aimbot/mod menu de Free Fire/Battle Royale.",
    ),
    SignatureRule(
        name="Regedit Free Fire (Arquivo / Pack)",
        domain=DOMAIN_BYPASS_FF,
        name_regexes=(
            r"(?<![a-z0-9])regedit[\s_.-]*(?:ff|free[\s_.-]*fire|hs|capa|aim|mobile|emu|emulador|bluestacks|msi|smartgaga|ldplayer|vip|pago|grudar|no[\s_.-]*recoil|puxa|sensi|v\d+)(?![a-z0-9])",
            r"(?<![a-z0-9])(?:ff|free[\s_.-]*fire|hs|capa|bluestacks|msi|smartgaga)[\s_.-]*regedit(?![a-z0-9])",
            r"(?<![a-z0-9])(?:auxilio[\s_.-]*(?:de[\s_.-]*)?mira|aim[\s_.-]*assist[\s_.-]*ff|sensi[\s_.-]*vip[\s_.-]*\.reg)(?![a-z0-9])",
        ),
        base_confidence=CONF_HIGH,
        description="Arquivo/pacote de regedit voltado a Free Fire (alteração de curva de mouse/mira).",
    ),
    SignatureRule(
        name="Macro Free Fire (Gelo / Capa / Arma)",
        domain=DOMAIN_BYPASS_FF,
        name_regexes=(
            r"(?<![a-z0-9])macro[\s_.-]*(?:ff|free[\s_.-]*fire|gelo|gel|agachando|capa|m1014|m1887|spas|awm|desert|ump|mp40|bluestacks|msi|smartgaga|ldplayer|emulador|recoil)(?![a-z0-9])",
            r"(?<![a-z0-9])(?:gelo[\s_.-]*agachando|gel[\s_.-]*rapido|switch[\s_.-]*awm|2[\s_.-]*awm|bug[\s_.-]*pixel)[\s_.-]*macro(?![a-z0-9])",
        ),
        base_confidence=CONF_HIGH,
        description="Arquivo/script de macro específico para mecânicas de Free Fire.",
    ),
    SignatureRule(
        name="Proxy / MITM (Proxifier / Fiddler / Charles / mitmproxy)",
        domain=DOMAIN_CONTEXTUAL,
        exact_exes=("proxifier.exe", "fiddler.exe", "fiddlereverywhere.exe", "charles.exe", "mitmproxy.exe", "mitmdump.exe", "mitmweb.exe", "httpdebuggerui.exe", "httpdebuggerpro.exe"),
        services=("httpdebuggerpro", "proxifierdrv"),
        registry_keys=(r"SOFTWARE\Initex\Proxifier", r"SOFTWARE\Microsoft\Fiddler2"),
        name_regexes=(r"\bproxifier\b", r"\bfiddler(?:\s*everywhere)?\b", r"\bcharles\s*proxy\b", r"\bmitmproxy\b", r"\bhttp\s*debugger\b"),
        base_confidence=CONF_INFO,
        description="Ferramenta de proxy/interceptação TLS (contextual para devs; frequentemente usada em bypass de login/UID do Free Fire).",
    ),
    SignatureRule(
        name="Artefato Free Fire / Battle Royale (APK / OBB / Libs)",
        domain=DOMAIN_BYPASS_FF,
        name_regexes=(
            r"\bcom\.dts\.freefire(?:th|max)\b",
            r"^main\.\d+\.com\.dts\.freefire(?:th|max)\.obb$",
            r"\b(?:libanogs|libil2cpp|libgcloud|libtersafe)\.so$",
            r"^global-metadata\.dat$",
        ),
        android_packages=("com.dts.freefireth", "com.dts.freefiremax"),
        base_confidence=CONF_MEDIUM,
        description="Pacote, OBB ou biblioteca nativa (.so) do Free Fire / anti-cheat encontrada solta no PC.",
    ),
    SignatureRule(
        name="Ferramenta Android Suspeita (GameGuardian / Magisk / LSPosed / Lucky Patcher)",
        domain=DOMAIN_CHEAT,
        name_regexes=(
            r"\bgame[\s_.-]?guardian\b",
            r"\blucky[\s_.-]?patcher\b",
            r"\b(?:magisk|kitsune[\s_.-]?mask|kernelsu|lsposed|edxposed|virtualxposed|taichi|shamiko|zygisk)\b",
            r"\bmt[\s_.-]?manager\b",
            r"\bgltools\b",
            r"\b(?:parallel\s*space|dual\s*space|vmos\s*pro|vphonegaga|f1\s*vm)\b",
        ),
        android_packages=(
            "catch_.me_.if_.you_.can_",
            "com.topjohnwu.magisk",
            "io.github.huskydg.magisk",
            "me.weishu.kernelsu",
            "org.lsposed.manager",
            "org.meowcat.edxposed.manager",
            "com.chelpus.lackypatch",
            "ru.sxbu.luckypatcher",
            "bin.mt.plus",
            "bin.mt.plus.canary",
            "com.n0n3m4.gltools",
            "io.va.exposed",
            "com.vmos.pro",
            "com.gaga.vphone",
            "com.lexa.fakegps",
            "com.incorporateapps.fakegps.fre",
        ),
        base_confidence=CONF_DEFINITIVE,
        description="App Android de edição de memória, root oculto, hooking Xposed ou espaço virtual.",
    ),
)

# Pacotes de jogos Battle Royale / FPS mobile monitorados dentro de emuladores/ADB
BATTLE_ROYALE_PACKAGES: dict[str, str] = {
    "com.dts.freefireth": "Garena Free Fire",
    "com.dts.freefiremax": "Garena Free Fire MAX",
    "com.tencent.ig": "PUBG Mobile (Global)",
    "com.pubg.krmobile": "PUBG Mobile (KR)",
    "com.pubg.imobile": "BGMI",
    "com.pubg.newstate": "NEW STATE Mobile",
    "com.activision.callofduty.shooter": "Call of Duty: Mobile",
    "com.garena.game.codm": "Call of Duty: Mobile (Garena)",
    "com.netease.newspike": "Blood Strike",
    "com.axlebolt.standoff2": "Standoff 2",
    "com.proximabeta.mf.uamo": "Arena Breakout",
    "com.farlightgames.samo.gp": "Farlight 84",
    "com.supercell.brawlstars": "Brawl Stars",
}

# Domínios relacionados a Garena / anti-cheat que NÃO deveriam estar bloqueados em C:\Windows\System32\drivers\etc\hosts
SUSPICIOUS_HOSTS_DOMAINS: tuple[str, ...] = (
    "garena.com",
    "freefiremobile.com",
    "ff.garena.com",
    "ggblueshark.com",
    "dl.aw.freefiremobile.com",
    "loginbp.ggblueshark.com",
    "version.ggbluefox.com",
    "tencent.com",
    "gcloudcs.com",
    "gcloudsdk.com",
    "anticheat",
    "battleye",
    "easyanticheat",
    "vanguard",
    "activision.com",
    "igamecj.com",
    "pubgmobile.com",
)

# Valores padrão limpos do Windows 10/11 em HKCU\Control Panel\Mouse
DEFAULT_WINDOWS_MOUSE_VALUES: dict[str, str] = {
    "MouseSensitivity": "10",
    "MouseSpeed": "1",
    "MouseThreshold1": "6",
    "MouseThreshold2": "10",
    "MouseTrails": "0",
    "SnapToDefaultButton": "0",
    "SwapMouseButtons": "0",
    "DoubleClickSpeed": "500",
    "DoubleClickHeight": "4",
    "DoubleClickWidth": "4",
    "MouseHoverHeight": "4",
    "MouseHoverWidth": "4",
    "MouseHoverTime": "400",
    "Beep": "No",
    "ExtendedSounds": "No",
    "ActiveWindowTracking": "0",
    "DoubleClickTime": "500",
}

DEFAULT_SMOOTH_MOUSE_X_CURVE = bytes.fromhex(
    "0000000000000000"
    "156e000000000000"
    "0040010000000000"
    "29dc030000000000"
    "0000280000000000"
)
DEFAULT_SMOOTH_MOUSE_Y_CURVE = bytes.fromhex(
    "0000000000000000"
    "fd11010000000000"
    "0024040000000000"
    "00fc120000000000"
    "00c0bb0100000000"
)

# Chaves nativas esperadas em HKCU\Control Panel\Mouse (qualquer outra chave fora daqui é suspeita de pack regedit!)
NATIVE_MOUSE_REG_KEYS: frozenset[str] = frozenset(k.lower() for k in (
    list(DEFAULT_WINDOWS_MOUSE_VALUES.keys())
    + [
        "SmoothMouseXCurve",
        "SmoothMouseYCurve",
        "MouseWheelRouting",
        "MouseVerticalWheelRouting",
        "TouchGate",
        "MouseThreshold",
        "MouseAccel",
    ]
))

# Palavras-chave típicas de packs "regedit FF" injetados em Control Panel\Mouse ou TouchPrediction
FF_REGEDIT_KEY_TOKENS: tuple[str, ...] = (
    "aim", "head", "hs", "capa", "fov", "lock", "recoil", "freefire", "garena",
    "sensi", "dpi", "grud", "puxa", "xit", "regedit", "touchsensitivity",
    "cpuspeed", "gpuspeed", "mousespeedup", "accuracy", "x_sens", "y_sens",
    "left", "right", "up", "down", "neck", "chest", "precision",
)

# Modelos de celular frequentemente usados para spoof em emuladores Free Fire (ex.: liberar 90 FPS / camuflar)
COMMON_EMULATOR_SPOOF_MODELS: tuple[str, ...] = (
    "asus_i001da", "asus_i001d", "asus_z01qd", "asus_i003dd", "asus_i005da",  # ROG Phone 1/2/3/5
    "oneplus a5000", "oneplus a6000", "hd1910", "in2020", "le2120",
    "sm-g988n", "sm-s908e", "sm-s918b", "sm-g977n", "sm-n976n",
    "m2012k11ac", "2201123g", "pixel 2 xl", "pixel 5",
)
