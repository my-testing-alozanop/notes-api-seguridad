"""Datos FICTICIOS de laboratorio. No son cuentas reales.

Las contrasenas pueden sobrescribirse con variables de entorno
APP_LAB_PASSWORD_ALICE / _BOB / _ADMIN.
"""
import os

LAB_USERS = [
    # (username, role)
    ("alice", "user"),
    ("bob", "user"),
    ("admin", "admin"),
]

_DEFAULT_LAB_PASSWORDS = {
    "alice": "Alice-Lab-2026!",
    "bob": "Bob-Lab-2026!",
    "admin": "Admin-Lab-2026!",
}


def lab_password(username: str) -> str:
    return os.environ.get(f"APP_LAB_PASSWORD_{username.upper()}", _DEFAULT_LAB_PASSWORDS[username])


# (username del dueno, titulo, contenido)
LAB_NOTES = [
    ("alice", "Lista de compras", "leche, pan, cafe"),
    ("alice", "Ideas de proyecto", "API de notas segura"),
    ("bob", "Notas privadas de Bob", "dato-confidencial-bob"),
]
