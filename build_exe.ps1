<#
.SYNOPSIS
    Compila o motor Rust e gera dist\RAWSearcher.exe usando o Python mais recente (py -3).
.EXAMPLE
    .\build_exe.ps1
#>
$ErrorActionPreference = "Stop"

$pyCmd = if (Get-Command py -ErrorAction SilentlyContinue) { @("py", "-3") } else { @("python") }
function Invoke-Py { param([string[]]$ArgsList) & $pyCmd[0] ($pyCmd[1..($pyCmd.Length - 1)] + $ArgsList) }

Write-Host "==> Verificando Python mais recente e PyInstaller..." -ForegroundColor Cyan
Invoke-Py @("--version")
Invoke-Py @("-m", "PyInstaller", "--version") 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller não encontrado. Instale com:" -ForegroundColor Yellow
    Write-Host "    py -3 -m pip install -r requirements-build.txt" -ForegroundColor Yellow
    exit 1
}

if (Test-Path (Join-Path $PSScriptRoot "rust_memscan\Cargo.toml")) {
    Write-Host "==> Compilando scanner de memória Rust..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot "build_rust.ps1")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> Rodando suite de testes antes do build..." -ForegroundColor Cyan
Invoke-Py @("-m", "unittest", "discover", "-s", "tests", "-v")
if ($LASTEXITCODE -ne 0) {
    Write-Error "Testes falharam. Build abortado."
    exit $LASTEXITCODE
}

Write-Host "==> Compilando dist\RAWSearcher.exe..." -ForegroundColor Cyan
Invoke-Py @("-m", "PyInstaller", "--noconfirm", "--clean", "unitsearch.spec")
if ($LASTEXITCODE -ne 0) {
    Write-Error "Falha no PyInstaller."
    exit $LASTEXITCODE
}

$exe = Join-Path $PSScriptRoot "dist\RAWSearcher.exe"
if (Test-Path $exe) {
    $hash = (Get-FileHash $exe -Algorithm SHA256).Hash
    $sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
    Write-Host ""
    Write-Host "Build concluído com sucesso!" -ForegroundColor Green
    Write-Host "  Arquivo : $exe ($sizeMb MB)"
    Write-Host "  SHA-256 : $hash"
}
