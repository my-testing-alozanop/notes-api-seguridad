"""Configuracion leida de variables de entorno (sin secretos en el codigo)."""
import os
import secrets

# Si no se define APP_JWT_SECRET se genera uno aleatorio por proceso:
# nunca hay un secreto fijo en el repositorio (ASVS V13 / V11).
JWT_SECRET = os.environ.get("APP_JWT_SECRET") or secrets.token_urlsafe(32)
JWT_ALG = "HS256"
TOKEN_TTL_MIN = int(os.environ.get("APP_TOKEN_TTL_MIN", "30"))


def db_path() -> str:
    """Ruta de la base SQLite. Se lee en cada llamada para que las pruebas usen una BD temporal."""
    return os.environ.get("APP_DB_PATH", "data/app.db")


def pbkdf2_iterations() -> int:
    """Iteraciones PBKDF2 (600k en uso normal; las pruebas usan menos para ir rapido)."""
    return int(os.environ.get("APP_PBKDF2_ITER", "600000"))
