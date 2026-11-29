# syntax=docker/dockerfile:1
# Imagen de la version CORREGIDA de Notes API.
# - Base python:3.12-slim (Debian): oficial, mantenida, sin compiladores ni herramientas
#   innecesarias -> menor superficie que python:3.12 (completa). Se eligio frente a alpine
#   porque usa glibc (las wheels de pydantic-core funcionan sin compilar).
# - Dependencias instaladas con --require-hashes (integridad de la cadena de suministro).
# - Se ejecuta como usuario sin privilegios (UID 10001).
# - La variante vulnerable (vulnerable/) NO se copia a la imagen.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_DB_PATH=/app/data/app.db

WORKDIR /app

# Aplica parches de seguridad publicados para Debian (Trivy detecto, p. ej., zlib1g
# CVE-2026-85091 HIGH con correccion disponible en la imagen base sin actualizar).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

COPY requirements.txt .
# El secreto opcional "extra_ca" permite construir detras de un proxy/antivirus que
# inspecciona TLS (p. ej. Norton) SIN desactivar la verificacion y SIN guardarlo en la imagen.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
        export PIP_CERT=/tmp/ca.pem; \
    fi; \
    pip install --require-hashes -r requirements.txt \
 && rm -f /tmp/ca.pem

COPY app/ ./app/
RUN mkdir -p /app/data && chown app:app /app/data

USER app

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
