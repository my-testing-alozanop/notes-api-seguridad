"""Hash de contrasenas con PBKDF2-HMAC-SHA256 (libreria estandar, sin dependencias extra)."""
import base64
import hashlib
import hmac
import secrets

from app.config import pbkdf2_iterations


def hash_password(password: str) -> str:
    iterations = pbkdf2_iterations()
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_b64, digest_b64 = stored.split("$")
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), base64.b64decode(salt_b64), int(iterations)
    )
    # Comparacion en tiempo constante
    return hmac.compare_digest(digest, base64.b64decode(digest_b64))
