"""Trazabilidad del recorrido interno de una solicitud (seccion 3.3 c).

Es instrumentacion local por logs, NO una solucion IAST.
"""
import logging


def test_trace_shows_authn_and_authz_for_foreign_note(client, login, first_note_id, caplog):
    """Entrada: alice -> GET /notes/{id de bob} con X-Request-ID=trace-demo-1.
    Esperado: el log muestra en orden HTTP_IN -> AUTHN_OK -> AUTHZ_DENY -> HTTP_OUT status=404,
    todas las lineas con el mismo request_id.
    """
    alice, bob = login("alice"), login("bob")
    bob_note = first_note_id(bob)
    caplog.set_level(logging.INFO, logger="app.trace")
    caplog.clear()

    r = client.get(f"/notes/{bob_note}", headers={**alice, "X-Request-ID": "trace-demo-1"})

    steps = [rec.getMessage().split()[0] for rec in caplog.records
             if getattr(rec, "request_id", None) == "trace-demo-1"]
    assert r.headers["X-Request-ID"] == "trace-demo-1"
    assert steps == ["HTTP_IN", "AUTHN_OK", "AUTHZ_DENY", "HTTP_OUT"]
    assert "status=404" in caplog.records[-1].getMessage()
