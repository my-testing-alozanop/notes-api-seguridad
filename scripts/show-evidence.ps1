<#
.SYNOPSIS
  Muestra en consola, con colores, la evidencia generada por run-checks.ps1
  (util para tomar capturas de pantalla legibles).
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\show-evidence.ps1 -Vista antes-despues
  powershell -ExecutionPolicy Bypass -File scripts\show-evidence.ps1 -Vista puertas
#>
param([ValidateSet("antes-despues", "puertas")][string]$Vista = "antes-despues")

$Reports = Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..")).Path "reports"
try { $Host.UI.RawUI.WindowTitle = "Notes API - evidencia ($Vista)" } catch {}
Clear-Host

function Show-Line([string]$l) {
    if ($l -match "^=+ ") { Write-Host $l -ForegroundColor Cyan }
    elseif ($l -match "HTTP 200 .*dato-confidencial-bob") { Write-Host $l -ForegroundColor Red }
    elseif ($l -match "HTTP 404|HTTP 200  \[\]") { Write-Host $l -ForegroundColor Green }
    elseif ($l -match "^DEF-") { Write-Host $l -ForegroundColor Yellow }
    elseif ($l -match "\bNO\s*$|FAILED|failed") { Write-Host $l -ForegroundColor Red }
    elseif ($l -match "BLOQUEO.*SI\s*$|passed") { Write-Host $l -ForegroundColor Green }
    else { Write-Host $l }
}

if ($Vista -eq "antes-despues") {
    Write-Host "Notes API - Reproduccion controlada de DEF-01 (BOLA/IDOR) y DEF-02 (SQLi)" -ForegroundColor White
    Write-Host "Fuente: reports\repro-antes-despues.txt, reports\pytest-*.txt  (generados por scripts\run-checks.ps1)" -ForegroundColor DarkGray
    Write-Host ""
    Get-Content (Join-Path $Reports "repro-antes-despues.txt") | ForEach-Object { Show-Line $_ }
    Write-Host "==================== Pruebas de regresion (pytest, mismas 20 pruebas)" -ForegroundColor Cyan
    $v = Get-Content (Join-Path $Reports "pytest-vulnerable.txt")
    $f = Get-Content (Join-Path $Reports "pytest-corregida.txt")
    Write-Host "ANTES  (APP_VARIANT=vulnerable):" -ForegroundColor Yellow
    $v | Where-Object { $_ -match "^FAILED" } | ForEach-Object { Show-Line "  $_" }
    $v | Where-Object { $_ -match "(passed|failed).* in " } | ForEach-Object { Show-Line "  $_" }
    Write-Host "DESPUES (version corregida):" -ForegroundColor Yellow
    $f | Where-Object { $_ -match "(passed|failed).* in " } | ForEach-Object { Show-Line "  $_" }
} else {
    Write-Host "Notes API - Resumen de puertas de seguridad (ejecucion local)" -ForegroundColor White
    Write-Host "Fuente: reports\resumen-puertas.txt (generado por scripts\run-checks.ps1)" -ForegroundColor DarkGray
    Get-Content (Join-Path $Reports "resumen-puertas.txt") | Where-Object { $_.Trim() } | ForEach-Object { Show-Line $_ }
}
Write-Host ""
