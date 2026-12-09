<#
.SYNOPSIS
    Compila o scanner de memória RAM em Rust (rust_memscan) e copia para bin\rawsearcher_memscan.exe.
.EXAMPLE
    .\build_rust.ps1
#>
$ErrorActionPreference = "Stop"

# Garante cargo/rustc no PATH mesmo em terminal aberto antes da instalação do Rust
$cargoPaths = @(
    "$env:USERPROFILE\.cargo\bin",
    "${env:ProgramFiles}\Rust stable MSVC 1.100\bin",
    "${env:ProgramFiles}\Rust\bin"
)
foreach ($cp in $cargoPaths) {
    if ((Test-Path $cp) -and ($env:PATH -notlike "*$cp*")) {
        $env:PATH = "$cp;$env:PATH"
    }
}
# Localiza instalação Rustlang.Rust.MSVC caso a pasta tenha número de versão
$rustProg = Get-ChildItem "${env:ProgramFiles}" -Directory -Filter "Rust*" -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName "bin" } | Where-Object { Test-Path (Join-Path $_ "cargo.exe") } | Select-Object -First 1
if ($rustProg -and ($env:PATH -notlike "*$rustProg*")) {
    $env:PATH = "$rustProg;$env:PATH"
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error "cargo não encontrado. Instale via: winget install Rustlang.Rust.MSVC"
    exit 1
}

Push-Location (Join-Path $PSScriptRoot "rust_memscan")
try {
    Write-Host "==> Rodando testes unitários em Rust (cargo test)..." -ForegroundColor Cyan
    cargo test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> Compilando release (cargo build --release)..." -ForegroundColor Cyan
    cargo build --release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

$src = Join-Path $PSScriptRoot "rust_memscan\target\release\rawsearcher_memscan.exe"
$binDir = Join-Path $PSScriptRoot "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$dst = Join-Path $binDir "rawsearcher_memscan.exe"
Copy-Item -Force $src $dst

$kb = [math]::Round((Get-Item $dst).Length / 1KB, 1)
$hash = (Get-FileHash $dst -Algorithm SHA256).Hash
Write-Host ""
Write-Host "Motor Rust compilado com sucesso!" -ForegroundColor Green
Write-Host "  Binário : $dst ($kb KB)"
Write-Host "  SHA-256 : $hash"
