"""Fixtures comunes.

Por defecto se prueba la version CORREGIDA (app/).
Con APP_VARIANT=vulnerable se ejecutan las MISMAS pruebas contra la variante
vulnerable, lo que produce la evidencia "antes" (las pruebas deben fallar).
"""
import os

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("APP_PBKDF2_ITER", "1000")  # rapido en pruebas; produccion usa 600000

from app.seed import lab_password  # noqa: E402


def _load_app():
    if os.environ.get("APP_VARIANT", "fixed") == "vulnerable":
        from vulnerable.main_vulnerable import app
    else:
        from app.main import app
    return app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Cliente HTTP con una base de datos nueva y aislada por prueba."""
    monkeypatch.setenv("APP_DB_PATH", str(tmp_path / "test.db"))
    with TestClient(_load_app()) as c:
        yield c


@pytest.fixture
def login(client):
    """Devuelve las cabeceras Authorization para un usuario de laboratorio."""

    def _login(username: str) -> dict:
        r = client.post("/auth/login", json={"username": username, "password": lab_password(username)})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    return _login


@pytest.fixture
def first_note_id(client):
    def _first(headers: dict) -> int:
        r = client.get("/notes", headers=headers)
        assert r.status_code == 200
        return r.json()[0]["id"]

    return _first
