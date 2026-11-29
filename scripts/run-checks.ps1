<#
.SYNOPSIS
  Ejecuta en local TODOS los controles de seguridad y guarda la evidencia en reports\.
  Solo requiere Docker Desktop (no hace falta instalar Python ni las herramientas).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\run-checks.ps1

.EXAMPLE
  # Si un antivirus/proxy inspecciona HTTPS (p. ej. Norton), pase su certificado raiz:
  powershell -ExecutionPolicy Bypass -File scripts\run-checks.ps1 -ExtraCa C:\certs\norton-root.pem

.PARAMETER Skip
  Lista de pasos a omitir: tests, sast, sca, policy, iac, container, repro, trace, dast
#>
param(
    [string]$ExtraCa = "",
    [string[]]$Skip = @()
)

$ErrorActionPreference = "Continue"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Reports = Join-Path $Root "reports"
New-Item -ItemType Directory -Force $Reports | Out-Null
Set-Location $Root

$SEMGREP  = "semgrep/semgrep:1.186.0"
$CONFTEST = "openpolicyagent/conftest:v0.71.1"
$CHECKOV  = "bridgecrew/checkov:3.4.6"
$TRIVY    = "aquasec/trivy:0.76.2"
$ZAP      = "ghcr.io/zaproxy/zaproxy:stable"
$TOOLS    = "notes-api-tools:local"
$APPIMG   = "notes-api:local"

# --- Certificado adicional (antivirus/proxy con inspeccion TLS) -----------------
$caMount = @()
$caBuild = @()
if ($ExtraCa) {
    $caPath = (Resolve-Path $ExtraCa).Path
    $caMount = @("-v", "${caPath}:/certs/extra.pem:ro")
    $caBuild = @("--secret", "id=extra_ca,src=$caPath")
}
$CA_SH = 'if [ -f /certs/extra.pem ]; then cat /etc/ssl/certs/ca-certificates.crt /certs/extra.pem > /tmp/ca.pem; export PIP_CERT=/tmp/ca.pem SSL_CERT_FILE=/tmp/ca.pem REQUESTS_CA_BUNDLE=/tmp/ca.pem; fi; '

$Results = New-Object System.Collections.ArrayList

function Write-Step([string]$t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

function Invoke-Logged([string]$LogName, [string[]]$DockerArgs) {
    $lines = & docker @DockerArgs 2>&1 | ForEach-Object { ("$_" -replace "\x1b\[[0-9;]*m", "") }
    $code = $LASTEXITCODE
    $lines | Out-File -Encoding utf8 (Join-Path $Reports $LogName)
    $lines | Select-Object -Last 12 | ForEach-Object { Write-Host "  $_" }
    Write-Host "  -> exit code $code  (log: reports\$LogName)" -ForegroundColor DarkGray
    return $code
}

function Add-Result([string]$Id, [string]$Control, [int]$Code, [string]$Expected, [string]$Type) {
    $ok = if ($Expected -eq "falla") { $Code -ne 0 } else { $Code -eq 0 }
    [void]$Results.Add([pscustomobject]@{
        Id = $Id; Control = $Control; Tipo = $Type; ExitCode = $Code
        Esperado = $Expected; Coincide = $(if ($ok) { "SI" } else { "NO" })
    })
}

function Invoke-Api([string]$Method, [string]$Url, [hashtable]$Headers = @{}, $Body = $null) {
    try {
        $p = @{ Method = $Method; Uri = $Url; Headers = $Headers; UseBasicParsing = $true }
        if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Compress); $p.ContentType = "application/json" }
        $r = Invoke-WebRequest @p
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Body = $r.Content }
    } catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { return [pscustomobject]@{ Status = -1; Body = $_.Exception.Message } }
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Body = $reader.ReadToEnd() }
    }
}

function Wait-Api([string]$BaseUrl) {
    for ($i = 0; $i -lt 30; $i++) {
        if ((Invoke-Api GET "$BaseUrl/health").Status -eq 200) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Get-LabToken([string]$BaseUrl, [string]$User, [string]$Pass) {
    $r = Invoke-Api POST "$BaseUrl/auth/login" @{} @{ username = $User; password = $Pass }
    return @{ Authorization = "Bearer " + ($r.Body | ConvertFrom-Json).access_token }
}

# --- Imagenes -----------------------------------------------------------------------
Write-Step "Preparando imagenes (herramientas y aplicacion)"
& docker build -q @caBuild -f Dockerfile.tools -t $TOOLS . | Out-Null
& docker build -q @caBuild -t $APPIMG . | Out-Null
Write-Host "  imagenes listas: $TOOLS, $APPIMG"
$mountSrc = @("-v", "${Root}:/src", "-w", "/src")

# --- B1 Pruebas -----------------------------------------------------------------------
if ($Skip -notcontains "tests") {
    Write-Step "B1 pytest - version CORREGIDA (debe pasar)"
    $c = Invoke-Logged "pytest-corregida.txt" (@("run", "--rm") + $mountSrc + @($TOOLS, "pytest", "-v", "-p", "no:cacheprovider", "--junitxml=reports/junit-corregida.xml"))
    Add-Result "B1" "pytest version corregida" $c "pasa" "BLOQUEO"

    Write-Step "Evidencia ANTES: mismas pruebas contra la variante VULNERABLE (debe fallar)"
    $c = Invoke-Logged "pytest-vulnerable.txt" (@("run", "--rm", "-e", "APP_VARIANT=vulnerable") + $mountSrc + @($TOOLS, "pytest", "-v", "-p", "no:cacheprovider", "--junitxml=reports/junit-vulnerable.xml"))
    Add-Result "EV-1" "pytest variante vulnerable" $c "falla" "EVIDENCIA"
}

# --- B2 SAST ----------------------------------------------------------------------------
if ($Skip -notcontains "sast") {
    Write-Step "Semgrep - prueba de reglas propias"
    $c = Invoke-Logged "semgrep-test-reglas.txt" (@("run", "--rm") + $mountSrc + @($SEMGREP, "semgrep", "--test", "semgrep/rules"))
    Add-Result "B2a" "semgrep --test reglas propias" $c "pasa" "BLOQUEO"

    Write-Step "Semgrep - analisis completo de app/ (reporte JSON)"
    $sh = $CA_SH + "semgrep scan --metrics=off --config p/python --config p/owasp-top-ten --config semgrep/rules --json --output reports/semgrep-app.json app/; semgrep scan --metrics=off --config p/python --config p/owasp-top-ten --config semgrep/rules --severity ERROR --error app/"
    $c = Invoke-Logged "semgrep-app.txt" (@("run", "--rm") + $caMount + $mountSrc + @("--entrypoint", "sh", $SEMGREP, "-c", $sh))
    Add-Result "B2" "Semgrep ERROR en app/" $c "pasa" "BLOQUEO"

    Write-Step "Semgrep - reglas propias sobre la variante VULNERABLE (debe detectar DEF-02)"
    $c = Invoke-Logged "semgrep-vulnerable.txt" (@("run", "--rm") + $mountSrc + @($SEMGREP, "semgrep", "scan", "--metrics=off", "--config", "semgrep/rules", "--error", "--json", "--output", "reports/semgrep-vulnerable.json", "vulnerable/"))
    Add-Result "EV-2" "Semgrep sobre variante vulnerable" $c "falla" "EVIDENCIA"
}

# --- B3 SCA + SBOM -------------------------------------------------------------------
if ($Skip -notcontains "sca") {
    Write-Step "B3 pip-audit"
    $sh = $CA_SH + "pip-audit -r requirements.txt --require-hashes -f json -o reports/pip-audit.json; pip-audit -r requirements.txt --require-hashes --desc on"
    $c = Invoke-Logged "pip-audit.txt" (@("run", "--rm") + $caMount + $mountSrc + @($TOOLS, "sh", "-c", $sh))
    Add-Result "B3" "pip-audit dependencias" $c "pasa" "BLOQUEO"

    Write-Step "SBOM CycloneDX 1.6 (JSON) + resumen directas/transitivas"
    $sh = "cyclonedx-py environment /opt/runtime/bin/python --of JSON --sv 1.6 --validate -o reports/sbom.cdx.json && python scripts/sbom_summary.py reports/sbom.cdx.json requirements.in --find starlette"
    $c = Invoke-Logged "sbom-resumen.txt" (@("run", "--rm") + $mountSrc + @($TOOLS, "sh", "-c", $sh))
    Add-Result "EV-3" "SBOM generado y validado" $c "pasa" "EVIDENCIA"
}

# --- B4 Politicas OPA ----------------------------------------------------------------
if ($Skip -notcontains "policy") {
    Write-Step "OPA - pruebas unitarias de la politica"
    $c = Invoke-Logged "opa-verify.txt" (@("run", "--rm", "-v", "${Root}:/project", "-w", "/project", $CONFTEST, "verify", "--policy", "policy"))
    Add-Result "B4a" "conftest verify (tests Rego)" $c "pasa" "BLOQUEO"

    Write-Step "OPA - Dockerfile real (entrada PERMITIDA)"
    $c = Invoke-Logged "opa-dockerfile.txt" (@("run", "--rm", "-v", "${Root}:/project", "-w", "/project", $CONFTEST, "test", "Dockerfile", "--policy", "policy"))
    Add-Result "B4b" "conftest Dockerfile real" $c "pasa" "BLOQUEO"

    Write-Step "OPA - Dockerfile inseguro de ejemplo (entrada DENEGADA)"
    $c = Invoke-Logged "opa-dockerfile-inseguro.txt" (@("run", "--rm", "-v", "${Root}:/project", "-w", "/project", $CONFTEST, "test", "policy/examples/Dockerfile.inseguro", "--parser", "dockerfile", "--policy", "policy"))
    Add-Result "EV-4" "conftest Dockerfile inseguro" $c "falla" "EVIDENCIA"
}

# --- B4 IaC Checkov ------------------------------------------------------------------
if ($Skip -notcontains "iac") {
    foreach ($d in @("lab-inseguro", "corregido")) {
        Write-Step "Checkov infra/$d"
        $sh = $CA_SH + "checkov -d infra/$d --framework terraform --compact --quiet --skip-download"
        $c = Invoke-Logged "checkov-$d.txt" (@("run", "--rm") + $caMount + $mountSrc + @("--entrypoint", "sh", $CHECKOV, "-c", $sh))
        if ($d -eq "corregido") { Add-Result "B4c" "Checkov infra/corregido" $c "pasa" "BLOQUEO" }
        else { Add-Result "EV-5" "Checkov infra/lab-inseguro" $c "falla" "EVIDENCIA" }
    }
}

# --- B5 Trivy ---------------------------------------------------------------------------
if ($Skip -notcontains "container") {
    $trivyBase = @("run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", "trivy-cache:/root/.cache")
    if ($ExtraCa) { $trivyBase += @("-v", "${caPath}:/certs/extra.pem:ro", "-e", "SSL_CERT_DIR=/certs:/etc/ssl/certs") }

    Write-Step "Trivy - inventario completo (advertencia)"
    $c = Invoke-Logged "trivy-completo.txt" ($trivyBase + @($TRIVY, "image", "--scanners", "vuln", "--format", "table", $APPIMG))

    Write-Step "Trivy - BLOQUEO: CRITICAL/HIGH con parche disponible"
    $c = Invoke-Logged "trivy-gate.txt" ($trivyBase + @($TRIVY, "image", "--scanners", "vuln", "--severity", "CRITICAL,HIGH", "--ignore-unfixed", "--exit-code", "1", $APPIMG))
    Add-Result "B5" "Trivy CRITICAL/HIGH corregibles" $c "pasa" "BLOQUEO"
}

# --- Reproduccion antes / despues (DEF-01 y DEF-02) ------------------------------
if ($Skip -notcontains "repro") {
    Write-Step "Reproduccion controlada ANTES (vulnerable :8001) / DESPUES (corregida :8000)"
    & docker rm -f notes-vuln notes-fixed 2>&1 | Out-Null
    # Ambas solo se publican en 127.0.0.1 (no accesibles desde la red)
    & docker run -d --name notes-vuln -p 127.0.0.1:8001:8001 -v "${Root}:/src" -w /src -e APP_DB_PATH=/tmp/vuln.db $TOOLS uvicorn vulnerable.main_vulnerable:app --host 0.0.0.0 --port 8001 | Out-Null
    & docker run -d --name notes-fixed -p 127.0.0.1:8000:8000 $APPIMG | Out-Null
    $out = New-Object System.Collections.ArrayList
    foreach ($t in @(@{ Name = "ANTES  (variante vulnerable)"; Url = "http://127.0.0.1:8001" }, @{ Name = "DESPUES (version corregida)"; Url = "http://127.0.0.1:8000" })) {
        if (-not (Wait-Api $t.Url)) { [void]$out.Add("$($t.Name): la API no respondio"); continue }
        $alice = Get-LabToken $t.Url "alice" "Alice-Lab-2026!"
        $bob = Get-LabToken $t.Url "bob" "Bob-Lab-2026!"
        $bobNote = ((Invoke-Api GET "$($t.Url)/notes" $bob).Body | ConvertFrom-Json)[0].id
        $r1 = Invoke-Api GET "$($t.Url)/notes/$bobNote" $alice
        $q = [uri]::EscapeDataString("x' OR 1=1 --")
        $r2 = Invoke-Api GET "$($t.Url)/notes/search?q=$q" $alice
        [void]$out.Add("==================== $($t.Name) - $($t.Url)")
        [void]$out.Add("DEF-01 BOLA: alice -> GET /notes/$bobNote (nota de bob)")
        [void]$out.Add("  HTTP $($r1.Status)  $($r1.Body)")
        [void]$out.Add("DEF-02 SQLi: alice -> GET /notes/search?q=x' OR 1=1 --")
        [void]$out.Add("  HTTP $($r2.Status)  $($r2.Body)")
        [void]$out.Add("")
    }
    $out | Out-File -Encoding utf8 (Join-Path $Reports "repro-antes-despues.txt")
    $out | ForEach-Object { Write-Host "  $_" }
    & docker rm -f notes-vuln notes-fixed 2>&1 | Out-Null
}

# --- Traza de una solicitud (3.3 c) --------------------------------------------------
if ($Skip -notcontains "trace") {
    Write-Step "Traza interna de una solicitud (instrumentacion local, NO IAST)"
    & docker rm -f notes-trace 2>&1 | Out-Null
    & docker run -d --name notes-trace -p 127.0.0.1:8002:8000 $APPIMG | Out-Null
    if (Wait-Api "http://127.0.0.1:8002") {
        $alice = Get-LabToken "http://127.0.0.1:8002" "alice" "Alice-Lab-2026!"
        $bob = Get-LabToken "http://127.0.0.1:8002" "bob" "Bob-Lab-2026!"
        $bobNote = ((Invoke-Api GET "http://127.0.0.1:8002/notes" $bob).Body | ConvertFrom-Json)[0].id
        $aliceNote = ((Invoke-Api GET "http://127.0.0.1:8002/notes" $alice).Body | ConvertFrom-Json)[0].id
        [void](Invoke-Api GET "http://127.0.0.1:8002/notes/$aliceNote" ($alice + @{ "X-Request-ID" = "trace-own-1" }))
        [void](Invoke-Api GET "http://127.0.0.1:8002/notes/$bobNote" ($alice + @{ "X-Request-ID" = "trace-foreign-1" }))
        [void](Invoke-Api GET "http://127.0.0.1:8002/notes/$bobNote" @{ "X-Request-ID" = "trace-noauth-1" })
        Start-Sleep -Seconds 1
        $log = & docker logs notes-trace 2>&1 | ForEach-Object { "$_" }
        $log | Out-File -Encoding utf8 (Join-Path $Reports "trace-completo.log")
        $log | Where-Object { $_ -match "\[trace-" } | Out-File -Encoding utf8 (Join-Path $Reports "trace-demo.txt")
        $log | Where-Object { $_ -match "\[trace-" } | ForEach-Object { Write-Host "  $_" }
    }
    & docker rm -f notes-trace 2>&1 | Out-Null
}

# --- DAST ZAP Baseline ----------------------------------------------------------------
if ($Skip -notcontains "dast") {
    Write-Step "ZAP Baseline contra el laboratorio (red Docker aislada)"
    & docker network create zaplab 2>&1 | Out-Null
    & docker rm -f notes-api-lab 2>&1 | Out-Null
    & docker run -d --name notes-api-lab --network zaplab $APPIMG | Out-Null
    Start-Sleep -Seconds 4
    $c1 = Invoke-Logged "zap-root.txt" @("run", "--rm", "--network", "zaplab", "-u", "root", "-v", "${Reports}:/zap/wrk:rw", $ZAP, "zap-baseline.py", "-t", "http://notes-api-lab:8000", "-r", "zap-root.html", "-J", "zap-root.json", "-I")
    $c2 = Invoke-Logged "zap-docs.txt" @("run", "--rm", "--network", "zaplab", "-u", "root", "-v", "${Reports}:/zap/wrk:rw", $ZAP, "zap-baseline.py", "-t", "http://notes-api-lab:8000/docs", "-r", "zap-docs.html", "-J", "zap-docs.json", "-I")
    & docker logs notes-api-lab 2>&1 | ForEach-Object { "$_" } | Out-File -Encoding utf8 (Join-Path $Reports "zap-rutas-alcanzadas.log")
    & docker rm -f notes-api-lab 2>&1 | Out-Null
    Remove-Item (Join-Path $Reports "zap.yaml") -ErrorAction SilentlyContinue
    Add-Result "DAST" "ZAP baseline raiz (solo advertencias)" $c1 "pasa" "ADVERTENCIA"
    Add-Result "DAST" "ZAP baseline /docs (solo advertencias)" $c2 "pasa" "ADVERTENCIA"
}

# --- Resumen ------------------------------------------------------------------------------
Write-Step "Resumen de puertas de seguridad"
$fecha = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$commit = (& git rev-parse --short HEAD 2>$null)
if (-not $commit) { $commit = "(sin commit)" }
$table = $Results | Format-Table -AutoSize | Out-String -Width 200
$summary = "Ejecucion: $fecha   Commit: $commit`n" + $table
$summary | Out-File -Encoding utf8 (Join-Path $Reports "resumen-puertas.txt")
Write-Host $summary
$bad = @($Results | Where-Object { $_.Coincide -eq "NO" })
if ($bad.Count -gt 0) { Write-Host "Hay $($bad.Count) resultado(s) distintos de lo esperado." -ForegroundColor Yellow; exit 1 }
Write-Host "Todos los controles se comportaron como se esperaba." -ForegroundColor Green
