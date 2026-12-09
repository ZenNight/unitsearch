<p align="center">
  <img src="docs/images/banner.png" alt="RAWSearcher v1.0 — Auditoria Forense Windows, Emuladores e Memória RAM (Rust)" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/versão-1.0-4fc3f7?style=flat-square&labelColor=0b0f17" alt="Versão 1.0">
  <img src="https://img.shields.io/badge/SO-Windows%2010%20%2F%2011-0078d4?style=flat-square&labelColor=0b0f17" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/Python-3.15%20(compat%203.10%2B)-3776ab?style=flat-square&labelColor=0b0f17" alt="Python 3.15">
  <img src="https://img.shields.io/badge/Rust-MemScan%20nativo%20(zero%20crates)-d97706?style=flat-square&labelColor=0b0f17" alt="Rust">
  <img src="https://img.shields.io/badge/modo-100%25%20somente%20leitura-38d39f?style=flat-square&labelColor=0b0f17" alt="Somente leitura">
</p>

# RAWSearcher v1.0

O **RAWSearcher** é uma ferramenta **gratuita, aberta e 100% somente leitura** para **auditoria forense (*telagem / SS*) no Windows 10 e 11**.  
Ele combina **Python 3.15** (17 coletores de registro, logs internos, disco e interface gráfica) com um **motor nativo em Rust** (análise rápida e ampla da **memória RAM** em múltiplas threads) — **sem nenhuma dependência externa obrigatória**.

### O que ele encontra em ~15 segundos?
- **20+ emuladores Android:** BlueStacks (4/5/10/X), MSI App Player, **SmartGaGa (ProjectTitan)**, LDPlayer (3–9), NoxPlayer, MEmu, GameLoop, MuMu, PhoenixOS/PrimeOS/BlissOS, WSA, Android Studio AVD, Genymotion, Google Play Games PC e outros.
- **Espelhamento e keymappers (mobilador):** `scrcpy`, `QtScrcpy`, `TC Games`, `Vysor`, `ApowerMirror`, `AnLink`, `MirrorTo`, `Panda Mouse Pro`, `Octopus`, `Mantis`.
- **Trapaças, bypass, macros e Free Fire:** Cheat Engine, injetores de DLL (`Extreme`, `Xenos`, `GH`, `kdmapper`), Frida, Process Hacker/System Informer, AutoHotkey, driver `Interception`, `BSTweaker`, bypass de emulador, **regedit de mouse** (`HKCU\Control Panel\Mouse`), OBBs/libs `.so` e **macros gravadas dentro do emulador**.
- **Análise ampla de memória RAM (Rust):** uso real de RAM/Commit/Kernel Pool, top processos, busca **ASCII e UTF-16LE**, regiões `RWX` privadas e **cabeçalhos PE ocultos (*manual-mapped DLL*)**.
- **Tentativas de esconder rastros (anti-forense):** executáveis **renomeados** (ex.: `HD-Player.exe` renomeado para `discord_helper.exe`), Event Logs limpos (`104`/`1102`), relógio alterado (`4616`), Prefetch limpo/desabilitado, USN Journal apagado, exclusões no Windows Defender e comandos de limpeza no PowerShell.

---

## Sumário

1. [Como usar em 3 passos (bem simples)](#como-usar-em-3-passos-bem-simples)
2. [Tour visual (fotos da interface)](#tour-visual-fotos-da-interface)
3. [Exemplos práticos do dia a dia](#exemplos-práticos-do-dia-a-dia)
4. [Como interpretar o veredito](#como-interpretar-o-veredito)
5. [Os 18 coletores forenses](#os-18-coletores-forenses)
6. [Referência rápida de opções (CLI)](#referência-rápida-de-opções-cli)
7. [Gerar um único `RAWSearcher.exe` (sem Python)](#gerar-um-único-rawsearcherexe-sem-python)
8. [Perguntas frequentes (FAQ)](#perguntas-frequentes-faq)
9. [Para desenvolvedores: testes, Ponytail e CodeGraph](#para-desenvolvedores-testes-ponytail-e-codegraph)

---

## Como usar em 3 passos (bem simples)

> **Não precisa instalar nenhum pacote com `pip`!** O RAWSearcher usa apenas bibliotecas nativas do Python e do Windows.

### Passo 1 — Baixe o projeto e tenha o Python instalado
Recomendamos **Python 3.15** (mais recente; também funciona a partir do 3.10):
```powershell
winget install Python.Python.3.15
git clone https://github.com/ZenNight/unitsearch.git rawsearcher
cd rawsearcher
```

### Passo 2 — *(Recomendado)* Compile o motor de memória em Rust
Se você quiser ativar a **análise ampla de memória RAM em Rust** (`bin\rawsearcher_memscan.exe`, ~299 KB):
```powershell
winget install Rustlang.Rust.MSVC
.\build_rust.ps1
```
*(Se pular este passo, o programa continua funcionando normalmente com os outros 17 coletores e avisa na aba de cobertura.)*

### Passo 3 — Abra a interface gráfica!
Escolha **qualquer uma** das duas formas:
- **Mais fácil:** dê **duplo-clique** no arquivo **`rawsearcher_gui.pyw`** (abre direto a janela, sem tela preta).
- **Pelo terminal (PowerShell):**
  ```powershell
  py -3 rawsearcher.py --gui
  ```

> **Dica de ouro:** para verificar **100%** dos registros (`Prefetch`, `BAM/DAM`, `Security` Event Log, `USN Journal`, `Amcache` e RAM de processos elevados), clique no botão **`Elevar (Admin)`** no canto superior direito da janela (ou abra o PowerShell como **Administrador**).

---

## Tour visual (fotos da interface)

> *Nota: todas as capturas abaixo são **fotos reais** do **RAWSearcher v1.0** rodando no Windows 11 com **dados fictícios (`ARENA-PC01`)**, para ilustrar uma detecção completa sem expor informações pessoais.*

### 1. Tela principal — Alvos, Evidências e Detalhes (PE + SHA-256)
Mostra o veredito geral em destaque, % de cobertura, uso de RAM, filtros rápidos por busca/domínio/confiança e, na parte inferior, os detalhes técnicos completos do item selecionado (como o nome original `HD-Player.exe` de um executável renomeado para `discord_helper.exe`).

![Tela principal RAWSearcher v1.0 — Alvos e Evidências](docs/images/gui_evidencias.png)

### 2. Aba Memória RAM (Motor Rust)
Exibe a saúde global da memória (RAM física, Commit, Kernel Pool paginado e não-paginado, total de handles), os maiores consumidores de RAM com contagem de regiões `RWX` / `PE Oculto` e permite clicar em **qualquer processo** para fazer uma varredura profunda só naquele PID (**`Escanear PID Selecionado (Profundo)`**).

![Aba Memória RAM (Rust) — RAWSearcher v1.0](docs/images/gui_memoria_rust.png)

### 3. Aba Cobertura & Log em tempo real
Lista todos os **18 coletores** com estado (`ok`, `parcial_sem_admin`, `pulado`, `erro`), tempo em milissegundos, itens verificados e log ao vivo — garantindo transparência total na auditoria.

![Aba Cobertura e Log — RAWSearcher v1.0](docs/images/gui_cobertura.png)

---

## Exemplos práticos do dia a dia

### Exemplo 1 — Telagem rápida com janela gráfica
```powershell
py -3 rawsearcher.py --gui
```
1. Clique em **`Elevar (Admin)`** (se aparecer `USUÁRIO COMUM`).
2. Clique em **`▶ Iniciar Varredura Completa`** (ou **`⚡ Só Memória RAM (Rust)`** para checar só a RAM em segundos).
3. Ao terminar, clique em **`Abrir Dashboard HTML`** ou **`Salvar JSON...`** para guardar a prova assinada com SHA-256.

### Exemplo 2 — Auditoria completa antes de uma final (terminal)
Abra o PowerShell **como Administrador** e rode:
```powershell
py -3 rawsearcher.py --forense-total --html relatorio.html --json relatorio.json
```
Isso ativa:
- Todos os 14 coletores padrão (registro, processos, Prefetch, PCA, Event Logs, Lixeira, configs/macros internas)
- **Memória RAM profunda em Rust** (`--memoria-profunda`)
- **NTFS USN Journal** (pega arquivos renomeados e apagados recentemente!)
- **Downloads de navegadores** (Chrome, Edge, Brave, Opera/GX, Vivaldi e Firefox — **somente** itens que batem assinaturas)
- **Amcache.hve** em Shadow Copies já existentes (100% somente leitura)
- **Varredura de disco inteiro** em todos os HDs/SSDs/pendrives conectados

### Exemplo 3 — Conferir se um jogador editou o relatório JSON
Todo JSON gerado pelo RAWSearcher contém um selo criptográfico `payload_sha256`. Se alguém mudar **1 única letra** antes de enviar ao árbitro, o verificador acusa na hora:
```powershell
py -3 rawsearcher.py --verificar-json relatorio.json
```
Saída esperada:
- `ÍNTEGRO — o relatório JSON não foi adulterado.` *(código `0`)*
- `ADULTERADO — o hash SHA-256 não confere com o conteúdo do relatório!` *(código `1`)*

### Exemplo 4 — Focar só nos últimos 7 dias (destaque nas últimas 48h)
```powershell
py -3 rawsearcher.py --forense-total --ultimos-dias 7 --destaque-dias 2 --html semana.html
```

### Exemplo 5 — Usar em outros jogos (sem regras específicas de Free Fire)
```powershell
py -3 rawsearcher.py --perfil generico --html relatorio.html
```

### Exemplo 6 — Auditar a memória RAM de um único processo suspeito (Rust direto)
```powershell
.\bin\rawsearcher_memscan.exe --pid 6842 --deep --progress
```
*(No modo `--pid`, o motor Rust inspeciona o processo escolhido profundamente até 1 GB e devolve JSON puro em `stdout`.)*

### Exemplo 7 — Adicionar assinaturas de um painel/cheat novo sem recompilar
Crie um arquivo `minhas_regras.json`:
```json
{
  "hashes": {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": {
      "target": "Painel Privado X",
      "domain": "cheat_injetor",
      "note": "Build v4.1"
    }
  },
  "rules": [
    {
      "name": "Loader Y",
      "domain": "cheat_injetor",
      "exact_exes": ["loadery.exe"],
      "name_regexes": ["(?<![a-z0-9])loadery(?![a-z0-9])"]
    }
  ]
}
```
E rode:
```powershell
py -3 rawsearcher.py --assinaturas-extra minhas_regras.json --html relatorio.html
```

*(Compatibilidade: `py -3 unitsearch.py` continua funcionando como atalho para `rawsearcher.py`.)*

---

## Como interpretar o veredito

| Veredito | Significado | Ação recomendada |
|---|---|---|
| **LIMPO** | Nenhum vestígio encontrado nos coletores executados | Confira se a cobertura está alta (rodou como Admin?) |
| **ATENÇÃO / CONTEXTUAL** | Apenas programas legítimos comuns (`Logitech G Hub`, `Razer Synapse`, `VirtualBox`, `AnyDesk`, `ADB`) ou indício muito fraco | **Não banir** por isso; apenas contexto informativo |
| **SUSPEITO — REVISÃO MANUAL** | Vestígio provável em uma única fonte (ex.: pasta antiga residual) | Abrir detalhes/data na aba *Alvos* ou *Linha do Tempo* |
| **ALERTA ANTI-FORENSE** | Sinais fortes de limpeza ou ocultação (log `104`/`1102` limpo, Prefetch vazio, USN apagado, binário renomeado) | Revisar imediatamente o horário do evento |
| **DETECTADO — ALTA CONFIANÇA** | Evidência definitiva **ou** confirmada por ≥ 2 fontes independentes | Conferir se está `EM EXECUÇÃO AGORA` ou a data exata do último uso |

### Por que o RAWSearcher tem pouquíssimos falsos positivos?
- **Fronteiras exatas + allowlist:** ignora nomes legítimos parecidos (`memusage`, `equinox`, `knox`, jogos NetEase como *Marvel Rivals*/*Naraka*, pacotes `.NET/Visual Studio` `Microsoft.*.android-x86`, `.vhd`/`.vhdx` do WSL/Docker/Bitdefender e o próprio `RAWSearcher`).
- **Desambiguação automática:** `HD-Player.exe` em `BlueStacks_msi*` conta apenas como **MSI App Player** (nunca duplica em BlueStacks).
- **Teto por coletor + deduplicação:** 500 arquivos na mesma pasta nunca ultrapassam o limite do coletor `filesystem` (`8` pontos).
- **Motor Rust protegido contra eco de texto:** navegadores, chats, editores/IDEs e sync de nuvem são ignorados na varredura global de strings (a menos que você peça `--pid` neles).

---

## Os 18 coletores forenses

| # | Coletor | Modo | Admin? | O que analisa |
|---|---|---|---|---|
| 1 | `processes` | Padrão | Parcial | Processos ativos, linha de comando (PEB), DLLs, janelas, **binário renomeado (PE)**, Authenticode e SHA-256 |
| 2 | `memory_rust` | Padrão | Parcial | **Motor Rust (`rawsearcher_memscan.exe`)**: RAM global/Commit/Kernel Pool, top processos, busca ASCII/UTF-16LE, `RWX` e **PE oculto** |
| 3 | `services_drivers` | Padrão | Parcial | Serviços SCM, drivers `.sys` (inclusive parados/órfãos), kernel drivers ativos, DOS devices (`\\.\BstkDrv`, `\\.\interception00`) e named pipes |
| 4 | `network_adb` | Padrão | Não | Portas ADB/Frida/scrcpy, NICs virtuais + MAC OUI, `hosts`, cache DNS e **regras de Firewall do Windows** |
| 5 | `adb_inspector` | Padrão* | Não | Consulta TCP somente leitura (`127.0.0.1:5037`, nunca abre daemon): modelo/spoof, `su`, jogos e APKs suspeitos |
| 6 | `registry_apps` | Padrão | Parcial | Chaves 64/32-bit, `Uninstall`, MSI, `App Paths`, `Run`, associações `.apk`/`.vdi`/`.vmdk`/`.ct`/`.ahk`, `AppX` e **Regedit Mouse FF** |
| 7 | `registry_execution` | Padrão | Parcial | **BAM/DAM**, **UserAssist (ROT13)**, **ShimCache (`10ts`)**, `MuiCache`, `AppCompatFlags`, `FeatureUsage`, **GameConfigStore**, **Áudio** e `DirectInput` |
| 8 | `registry_shell` | Padrão | Não | `RunMRU`, `TypedPaths`, `WordWheelQuery`, `RecentDocs`, `ComDlg32`, **ShellBags (`BagMRU`)**, USB/ADB e **exclusões do Defender** |
| 9 | `prefetch` | Padrão | **Sim** | `C:\Windows\Prefetch\*.pf` com **descompressão MAM (Win10/11)**, 8 timestamps UTC, contagem e **DLLs referenciadas** |
| 10 | `pca_wer_logs` | Padrão | Parcial | **PCA Win11** (`PcaAppLaunchDic.txt`, `PcaGeneralDb*.txt`), **WER**, `CrashDumps`, `setupapi.dev.log`, `MPLog`, `PSReadLine` e **Tasks XML** |
| 11 | `eventlogs` | Padrão | Parcial | `.evtx` via `wevtutil` XML: `System`, `Security`, `Application`, `Defender`, `TaskScheduler`, `PowerShell 4104` e `Kernel-PnP` |
| 12 | `recycle_lnk` | Padrão | Parcial | **`$Recycle.Bin` (`$I*` v1/v2)**, atalhos `.lnk`, **JumpLists** e **`Zone.Identifier` ADS** (URL original do download) |
| 13 | `filesystem` | Padrão / `--profundo` | Não | Pastas alvo com **colapso de pasta**, `.vdi`/`.vmdk`/`.vhdx`, `.apk`/`.obb`, `.ahk`/`.au3`/`.amc`, `.reg` e PE anti-renomeação |
| 14 | `emulator_internals` | Padrão | Parcial | Configs, logs, keymaps e **macros gravadas** (BlueStacks/MSI, LDPlayer, SmartGaGa) + `bcdedit` dual-boot |
| 15 | `usn_journal` | `--forense-total` | **Sim** | `FSCTL_READ_USN_JOURNAL`: criações, **renomeações (`OLD → NEW`)** e exclusões recentes + limpeza de Prefetch/USN |
| 16 | `browsers` | `--forense-total` | Não | Cópia temporária somente leitura dos **downloads** (Chrome, Edge, Brave, Opera/GX, Vivaldi, Firefox), filtrados por assinatura |
| 17 | `amcache_vss` | `--forense-total` | **Sim** | Parser `regf` puro para `Amcache.hve` em Shadow Copies existentes (ou `--amcache-arquivo PATH`) |
| 18 | `antiforensics` | Padrão | Não | Consolida uptime baixo, serviços parados/desabilitados, Prefetch vazio, logs limpos, relógio alterado, VM aninhada e datas futuras |

---

## Referência rápida de opções (CLI)

| Opção | Padrão | O que faz |
|---|---|---|
| `--gui` | off | Abre a interface gráfica desktop |
| `--perfil {freefire,generico}` | `freefire` | Escolhe o perfil de assinaturas |
| `--forense-total` | off | Ativa `--profundo` + `--memoria-profunda` + `--usn` + `--navegadores` + `--amcache` |
| `--sem-memoria` | off | Pula o scanner de memória RAM em Rust |
| `--memoria-profunda` | off | Sobe o limite do motor Rust para 512 MB/proc e 4 GB total |
| `--profundo` / `--profundidade N` | off / `8` | Varre todos os discos montados |
| `--usn` | off | Ativa NTFS USN Journal (**Admin**) |
| `--navegadores` | off | Ativa leitura filtrada de downloads de navegadores |
| `--amcache` / `--amcache-arquivo PATH` | off | Analisa `Amcache.hve` via Shadow Copy existente ou arquivo offline |
| `--criar-vss` | off | *(Opt-in explícito, Admin)* Cria e remove snapshot VSS temporário se não houver Shadow Copy |
| `--sem-adb` | off | Desativa consulta ADB na porta 5037 |
| `--ultimos-dias N` / `--destaque-dias N` | `30` / `7` | Janela de logs/USN e destaque de uso recente |
| `--assinaturas-extra JSON` | — | Carrega hashes SHA-256 e regexes extras |
| `--json PATH` / `--html PATH` | — | Salva relatório JSON (assinado) e dashboard HTML offline |
| `--verificar-json PATH` | — | Valida o hash `payload_sha256` de um relatório JSON |
| `--elevar` | off | Pede elevação UAC do Windows |
| `--sem-cor` / `--silencioso` / `--versao` | off | Controla saída no terminal e exibe `RAWSearcher 1.0.0` |

**Códigos de saída (`$LASTEXITCODE`):** `0` = concluído (`LIMPO`/`ATENÇÃO`/`SUSPEITO`) ou JSON íntegro · `10` = `DETECTADO` ou `ALERTA ANTI-FORENSE` · `1` = JSON adulterado/inválido · `2` = erro de ambiente.

---

## Gerar um único `RAWSearcher.exe` (sem Python)

Ideal para distribuir em campeonatos (o jogador só precisa dar duplo-clique, **sem instalar Python nem Rust**):

```powershell
py -3 -m pip install -r requirements-build.txt
.\build_exe.ps1
```

O script compila `bin\rawsearcher_memscan.exe`, roda todos os testes e gera **`dist\RAWSearcher.exe`** (já com GUI, CLI e motor Rust embutidos) + exibe o hash SHA-256. Ao dar duplo-clique no `.exe`, ele abre a **interface gráfica** automaticamente.

---

## Perguntas frequentes (FAQ)

- **O RAWSearcher modifica, apaga ou envia algum arquivo pela internet?**  
  **Não.** Ele é 100% offline e somente leitura (a única exceção opt-in é `--criar-vss`, que cria e apaga um snapshot VSS temporário do Windows se você pedir explicitamente).
- **Ele mostra meu histórico pessoal de sites visitados?**  
  **Não.** Mesmo com `--navegadores` ou `--forense-total`, ele lê **apenas a tabela de downloads** e descarta tudo que não corresponda às assinaturas.
- **Preciso rodar como Administrador?**  
  Não é obrigatório para testar, mas **é muito recomendado** em auditorias reais: sem Admin o Windows bloqueia `Prefetch`, `BAM/DAM`, `Security` Event Log, `USN Journal`, `Amcache`, exclusões do Defender e a RAM de processos elevados. O programa mostra claramente a % de cobertura no topo.
- **Por que usar Python + Rust juntos?**  
  Python dá clareza, manutenção rápida, GUI nativa (`tkinter`/Tk 9.0) e parsers legíveis sem dependências; **Rust** entrega leitura paralela segura de gigabytes de memória RAM em poucos segundos num binário de ~299 KB.
- **O meu antivírus pode avisar sobre o `rawsearcher_memscan.exe`?**  
  Ferramentas de leitura de memória compiladas localmente não possuem certificado comercial. Todo o código-fonte está aberto em [`rust_memscan/src/main.rs`](rust_memscan/src/main.rs) — você mesmo compila e verifica o SHA-256.

---

## Para desenvolvedores: testes, Ponytail e CodeGraph

### Rodar todos os testes
```powershell
# Testes Python (30 testes unitários no Python 3.15)
py -3 -m unittest discover -s tests -v

# Testes Rust + build release
.\build_rust.ps1
```

### Estrutura do projeto
```text
rawsearcher/
├── rawsearcher.py                 # Entrada principal (CLI / --gui)
├── rawsearcher_gui.pyw            # Atalho sem console (duplo-clique -> GUI)
├── unitsearch.py                  # Atalho de compatibilidade legado
├── rust_memscan/                  # Crate Rust (zero crates externas) — scanner de RAM
│   ├── Cargo.toml
│   └── src/main.rs
├── bin/                           # Saída compilada: rawsearcher_memscan.exe
├── docs/images/                   # Banner e screenshots reais da interface
├── unitsearch_core/
│   ├── gui.py                     # Interface gráfica desktop HiDPI (tkinter/ttk)
│   ├── models.py                  # Dataclasses e schema v1.0
│   ├── win32_api.py               # Bindings ctypes Win32 (independentes de idioma)
│   ├── utils.py                   # FILETIME, ROT13, SHA-256, ADS, device->drive
│   ├── scoring.py                 # Deduplicação, caps por coletor, corroboração e timeline
│   ├── engine.py                  # Orquestrador isolado com relatório de cobertura
│   ├── cli.py                     # CLI, flags, --gui, --verificar-json e --elevar
│   ├── signatures/                # Regras tipadas (emulators, cheats, freefire + JSON extra)
│   ├── parsers/                   # Parsers binários (.pf MAM, ShimCache, UserAssist, .lnk, $I*, ShellBags, regf, PE)
│   ├── collectors/                # 18 coletores forenses (inclui memory_rust.py)
│   └── reporters/                 # Console ANSI, JSON (SHA-256) e HTML offline (anti-XSS)
├── tests/                         # Suíte unittest (Python 3.15+)
├── build_rust.ps1                 # Testa e compila bin\rawsearcher_memscan.exe
├── build_exe.ps1                  # Compila Rust + gera dist\RAWSearcher.exe
├── pyproject.toml / .python-version
├── unitsearch.spec                # Spec PyInstaller onefile (CLI + GUI + Rust)
├── .agents/skills/                # 6 skills do Ponytail para agentes de IA
└── AGENTS.md                      # Regras Ponytail do repositório
```

### Ferramentas de IA configuradas neste repositório

#### 1. Ponytail ([DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) — v5.3.3, MIT)
Skill que mantém agentes de IA focados em código enxuto (YAGNI, stdlib primeiro, menor diff completo). **Já vem incluída** em [`AGENTS.md`](AGENTS.md) e [`.agents/skills/`](.agents/skills/) com os 6 comandos (`/ponytail`, `/ponytail-review`, `/ponytail-audit`, `/ponytail-debt`, `/ponytail-gain`, `/ponytail-help`).

Instalação global opcional:
- **Antigravity CLI:** `agy plugin install https://github.com/DietrichGebert/ponytail`
- **Claude Code:** `/plugin marketplace add DietrichGebert/ponytail` e `/plugin install ponytail@ponytail`
- **Codex:** `codex plugin marketplace add DietrichGebert/ponytail && codex plugin add ponytail@ponytail`
- **Gemini CLI:** `gemini extensions install https://github.com/DietrichGebert/ponytail`
- **Copilot CLI:** `copilot plugin marketplace add DietrichGebert/ponytail && copilot plugin install ponytail@ponytail`

#### 2. CodeGraph ([codegraph-ai/CodeGraph](https://github.com/codegraph-ai/CodeGraph) — v0.21.0, Apache-2.0)
Servidor MCP local em Rust que gera um grafo semântico de código em **38 linguagens** (`tree-sitter`) e expõe **42 ferramentas MCP**.

**Instalação no Windows (PowerShell com verificação SHA-256):**
```powershell
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$binDir = Join-Path $env:USERPROFILE '.codegraph\bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$base = 'https://github.com/codegraph-ai/CodeGraph/releases/download/v0.21.0'

foreach ($f in @('codegraph-server-win32-x64.exe.sha256','onnxruntime.dll.sha256','onnxruntime.dll','codegraph-server-win32-x64.exe')) {
  $wc = New-Object System.Net.WebClient
  $wc.Headers.Add('User-Agent', 'CodeGraph-Installer')
  $wc.DownloadFile("$base/$f", (Join-Path $binDir $f))
}
foreach ($bin in @('codegraph-server-win32-x64.exe', 'onnxruntime.dll')) {
  $bp = Join-Path $binDir $bin
  $expected = ((Get-Content "$bp.sha256" -Raw).Trim() -split '\s+')[0].ToLower()
  $actual = (Get-FileHash $bp -Algorithm SHA256).Hash.ToLower()
  if ($expected -ne $actual) { Remove-Item $bp -Force; throw "SHA-256 inválido para $bin!" }
  Write-Host "[OK] $bin" -ForegroundColor Green
}
```
*(No Linux/macOS, baixe o binário + `.sha256` em [CodeGraph Releases](https://github.com/codegraph-ai/CodeGraph/releases), valide com `sha256sum -c` e salve em `~/.codegraph/bin/codegraph-server`.)*

**Configuração MCP** (`~/.gemini/config/mcp_config.json` no Antigravity, `~/.claude.json` no Claude Code ou `~/.cursor/mcp.json` no Cursor):
```json
{
  "mcpServers": {
    "codegraph": {
      "command": "C:\\Users\\SEU_USUARIO\\.codegraph\\bin\\codegraph-server-win32-x64.exe",
      "args": ["--mcp"]
    }
  }
}
```
*(Reinicie a sessão/MCP após editar. Extensões oficiais de VS Code e JetBrains reutilizam `~/.codegraph/bin` automaticamente.)*
