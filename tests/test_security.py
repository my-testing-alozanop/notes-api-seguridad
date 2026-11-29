"""Pruebas automatizadas de controles de seguridad (seccion 3.3 b y 3.4).

Cada prueba documenta:
  * Requisito/Defecto vinculado
  * Entrada: condiciones de la solicitud
  * Esperado: comportamiento correcto
Las aserciones son objetivas (codigo HTTP y contenido de la respuesta).

Usuarios de laboratorio (ficticios): alice (user), bob (user), admin (admin).
"""
import base64
import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app import config


def _b64url(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# ---------------------------------------------------------------- T1
def test_t1_owner_can_read_own_note(client, login, first_note_id):
    """T1 - Acceso legitimo a recurso propio (REQ-02, control positivo de DEF-01).
    Entrada: alice autenticada -> GET /notes/{id} de una nota propia.
    Esperado: 200 y owner_id igual al id de alice.
    """
    alice = login("alice")
    alice_id = client.get("/auth/me", headers=alice).json()["id"]
    note_id = first_note_id(alice)

    r = client.get(f"/notes/{note_id}", headers=alice)

    assert r.status_code == 200
    assert r.json()["id"] == note_id
    assert r.json()["owner_id"] == alice_id


# ---------------------------------------------------------------- T2 (DEF-01 BOLA)
def test_t2_user_cannot_read_foreign_note(client, login, first_note_id):
    """T2 - Denegacion de acceso a recurso ajeno (REQ-02, prueba NEGATIVA de DEF-01).
    Entrada: alice autenticada -> GET /notes/{id} de una nota de bob.
    Esperado: 404 y el contenido de bob NO aparece en la respuesta.
    """
    alice, bob = login("alice"), login("bob")
    bob_note = first_note_id(bob)

    r = client.get(f"/notes/{bob_note}", headers=alice)

    assert r.status_code == 404
    assert "dato-confidencial-bob" not in r.text


def test_t2b_user_cannot_delete_foreign_note(client, login, first_note_id):
    """T2b - Un usuario no puede borrar notas ajenas (DEF-01, variante DELETE).
    Entrada: alice -> DELETE /notes/{id de bob}.
    Esperado: 404 y la nota de bob sigue existiendo para bob (200).
    """
    alice, bob = login("alice"), login("bob")
    bob_note = first_note_id(bob)

    r = client.delete(f"/notes/{bob_note}", headers=alice)

    assert r.status_code == 404
    assert client.get(f"/notes/{bob_note}", headers=bob).status_code == 200


# ---------------------------------------------------------------- T3 autenticacion
def test_t3_request_without_token_is_rejected(client):
    """T3 - Solicitud sin autenticacion (REQ-01).
    Entrada: GET /notes sin cabecera Authorization.
    Esperado: 401 con cabecera WWW-Authenticate: Bearer.
    """
    r = client.get("/notes")

    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Bearer"


def _forged_tokens() -> dict:
    now = datetime.now(timezone.utc)
    claims = {"sub": "1", "username": "alice", "role": "admin", "exp": now + timedelta(minutes=5)}
    return {
        "basura": "abc.def.ghi",
        "firma_con_otra_clave": jwt.encode(claims, "clave-del-atacante-suficientemente-larga-32b", algorithm="HS256"),
        "expirado": jwt.encode({**claims, "exp": now - timedelta(minutes=1)}, config.JWT_SECRET, algorithm="HS256"),
        "alg_none": f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({**claims, 'exp': int(claims['exp'].timestamp())})}.",
    }


@pytest.mark.parametrize("kind", list(_forged_tokens().keys()))
def test_t3b_invalid_tokens_are_rejected(client, kind):
    """T3b - Token no valido (REQ-01).
    Entrada: GET /notes con un token basura / firmado con otra clave / expirado / alg=none.
    Esperado: 401 en todos los casos.
    """
    token = _forged_tokens()[kind]

    r = client.get("/notes", headers={"Authorization": f"Bearer {token}"})

    assert r.status_code == 401


# ---------------------------------------------------------------- T4 entradas (DEF-02 SQLi)
def test_t4_sql_injection_in_search_does_not_leak_data(client, login):
    """T4 - Validacion de entrada inesperada (REQ-03, prueba NEGATIVA de DEF-02).
    Entrada: alice -> GET /notes/search?q=x' OR 1=1 --
    Esperado: 200, lista vacia (ningun titulo contiene ese texto) y nunca notas de otro usuario.
    """
    alice = login("alice")
    alice_id = client.get("/auth/me", headers=alice).json()["id"]

    r = client.get("/notes/search", params={"q": "x' OR 1=1 --"}, headers=alice)

    assert r.status_code == 200
    assert r.json() == []
    assert all(n["owner_id"] == alice_id for n in r.json())
    assert "dato-confidencial-bob" not in r.text


def test_t4b_legitimate_search_still_works(client, login):
    """T4b - Prueba POSITIVA de DEF-02: la busqueda legitima se conserva.
    Entrada: alice -> GET /notes/search?q=compras
    Esperado: 200 y exactamente la nota "Lista de compras".
    """
    alice = login("alice")

    r = client.get("/notes/search", params={"q": "compras"}, headers=alice)

    assert r.status_code == 200
    assert [n["title"] for n in r.json()] == ["Lista de compras"]


def test_t4c_like_wildcards_are_treated_as_text(client, login):
    """T4c - Los comodines % y _ se tratan como texto literal (REQ-03).
    Entrada: alice -> GET /notes/search?q=%
    Esperado: 200 y lista vacia (ningun titulo contiene '%').
    """
    alice = login("alice")

    r = client.get("/notes/search", params={"q": "%"}, headers=alice)

    assert r.status_code == 200
    assert r.json() == []


@pytest.mark.parametrize(
    "method,url,body",
    [
        ("POST", "/notes", {"title": "t", "content": "c", "owner_id": 2}),  # campo extra (asignacion masiva)
        ("POST", "/notes", {"title": "", "content": "c"}),                  # titulo vacio
        ("POST", "/notes", {"title": "x" * 101, "content": "c"}),           # titulo demasiado largo
        ("GET", "/notes/search?q=" + "a" * 101, None),                      # q demasiado largo
        ("GET", "/notes/abc", None),                                        # id no numerico
        ("GET", "/notes/0", None),                                          # id fuera de rango
    ],
)
def test_t4d_unexpected_input_is_rejected(client, login, method, url, body):
    """T4d - Entradas inesperadas se rechazan con 422 (REQ-03).
    Entrada: cuerpo/parametros que violan el esquema.
    Esperado: 422 y ninguna nota creada.
    """
    alice = login("alice")
    before = len(client.get("/notes", headers=alice).json())

    r = client.request(method, url, json=body, headers=alice)

    assert r.status_code == 422
    assert len(client.get("/notes", headers=alice).json()) == before


# ---------------------------------------------------------------- T5 rol / regla de negocio
def test_t5_regular_user_cannot_delete_users(client, login):
    """T5 - Restriccion por rol (REQ-04).
    Entrada: alice (rol user) -> DELETE /admin/users/{id de bob}.
    Esperado: 403 y bob puede seguir autenticandose.
    """
    alice = login("alice")
    bob_id = client.get("/auth/me", headers=login("bob")).json()["id"]

    r = client.delete(f"/admin/users/{bob_id}", headers=alice)

    assert r.status_code == 403
    assert login("bob")  # sigue existiendo


def test_t5b_admin_can_delete_user_but_not_himself(client, login):
    """T5b - Uso legitimo del rol admin + regla de negocio (REQ-04).
    Entrada: admin -> DELETE /admin/users/{bob}; admin -> DELETE /admin/users/{admin}.
    Esperado: 204 para bob; 400 al intentar eliminarse a si mismo.
    """
    admin = login("admin")
    admin_id = client.get("/auth/me", headers=admin).json()["id"]
    bob_id = client.get("/auth/me", headers=login("bob")).json()["id"]

    assert client.delete(f"/admin/users/{bob_id}", headers=admin).status_code == 204
    assert client.delete(f"/admin/users/{admin_id}", headers=admin).status_code == 400
