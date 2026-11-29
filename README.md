# Notes API: auditoría, remediación y automatización de controles de seguridad

API REST de laboratorio (FastAPI + SQLite + JWT) para la actividad integradora del curso
*Seguridad en Aplicaciones* (UMG). Todo se ejecuta en local con **cuentas y datos ficticios**.

> ⚠️ `vulnerable/` contiene una **variante vulnerable intencional** (DEF-01 BOLA y DEF-02 SQLi)
> con fines didácticos. Solo se ejecuta en `127.0.0.1`, la imagen Docker no la incluye y
> no debe exponerse a Internet. La versión que se libera es `app/`.

## Estructura

| Ruta | Contenido |
|---|---|
| `app/` | Versión **corregida** de la API |
| `vulnerable/` | Variante **vulnerable** aislada (solo laboratorio) |
| `tests/` | Pruebas de seguridad (pytest) y prueba de traza |
| `semgrep/rules/` | Reglas Semgrep propias y sus casos de prueba |
| `policy/` | Política OPA/Rego para Dockerfile, sus pruebas y un ejemplo denegado |
| `infra/lab-inseguro/`, `infra/corregido/` | Terraform inseguro y corregido (solo análisis con Checkov) |
| `.github/workflows/` | `ci.yml` (puertas B1–B5) y `dast.yml` (ZAP Baseline) |
| `Dockerfile` | Imagen de la aplicación (no-root, hashes, parches de SO) |
| `Dockerfile.tools` | Imagen de herramientas para correr todo en local |
| `scripts/run-checks.ps1` | Ejecuta todos los controles y guarda la evidencia en `reports/` |
| `scripts/sbom_summary.py` | Resume el SBOM (directas/transitivas) y localiza un paquete |
| `docs/` | Capturas e informe |

## Usuarios de laboratorio (ficticios)

| Usuario | Contraseña | Rol |
|---|---|---|
| alice | `Alice-Lab-2026!` | user |
| bob | `Bob-Lab-2026!` | user |
| admin | `Admin-Lab-2026!` | admin |

## Endpoints

| Método | Ruta | Protección |
|---|---|---|
| POST | `/auth/login` | pública → devuelve JWT |
| GET | `/auth/me` | autenticado |
| GET/POST | `/notes` | autenticado (solo notas propias) |
| GET | `/notes/search?q=` | autenticado, entrada del cliente |
| GET/DELETE | `/notes/{id}` | autenticado + **dueño** del recurso |
| GET | `/admin/users` | rol admin |
| DELETE | `/admin/users/{id}` | rol admin + regla “no eliminarse a sí mismo” |

## Requisitos

- Windows 10/11 con **Docker Desktop** (suficiente para todo).
- Opcional: Python 3.12 si quiere ejecutar la API fuera de Docker.
- Git y una cuenta de GitHub para el pipeline.

## Reproducir todos los controles (un solo comando)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-checks.ps1
# Si un antivirus inspecciona HTTPS (p. ej. Norton), agregue su certificado raíz:
powershell -ExecutionPolicy Bypass -File scripts\run-checks.ps1 -ExtraCa C:\certs\norton-root.pem
```

Genera en `reports/`: resultados de pytest (corregida y vulnerable), Semgrep, pip-audit,
SBOM CycloneDX, OPA, Checkov, Trivy, la reproducción antes/después, la traza y ZAP,
además de `resumen-puertas.txt`.

## Ejecutar la API

```powershell
docker build -t notes-api:local .
docker run --rm -p 127.0.0.1:8000:8000 notes-api:local
# http://127.0.0.1:8000/docs
```

Sin Docker (Python 3.12):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install --require-hashes -r requirements.txt; pip install -r requirements-dev.txt
pytest -v                                  # versión corregida (20 pruebas pasan)
$env:APP_VARIANT="vulnerable"; pytest -v   # variante vulnerable (5 pruebas fallan)
Remove-Item Env:APP_VARIANT
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Variables de entorno

| Variable | Uso | Valor por defecto |
|---|---|---|
| `APP_JWT_SECRET` | clave HMAC de los JWT | aleatoria por proceso |
| `APP_DB_PATH` | ruta de SQLite | `data/app.db` |
| `APP_TOKEN_TTL_MIN` | vigencia del token (min) | `30` |
| `APP_ENABLE_DOCS` | habilita `/docs` y `/openapi.json` | `true` (usar `false` en producción) |
| `APP_VARIANT` | solo pruebas: `vulnerable` usa la variante vulnerable | `fixed` |

## Pipeline CI/CD

- `ci.yml`: puertas **B1** pytest · **B2** Semgrep (ERROR) · **B3** pip-audit · **B4** OPA/Conftest + Checkov · **B5** Trivy (CRITICAL/HIGH con parche).
  Los pasos se nombran `BLOQUEO:` (detiene el pipeline), `ADVERTENCIA:` (informa) o `EVIDENCIA:` (genera artefactos).
- `dast.yml`: ZAP Baseline contra el contenedor de la propia API en una red Docker aislada del runner.
