"""Instrumentacion local (NO es IAST): registra el recorrido de cada solicitud.

Cada linea de log lleva el mismo request_id, de modo que se puede seguir una
solicitud desde la entrada HTTP -> autenticacion -> verificacion de permisos ->
respuesta.
"""
import contextvars
import logging
import re
import time
import uuid

from fastapi import Request

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
log = logging.getLogger("app.trace")

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{1,36}$")


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get()
        return True


def setup_logging() -> None:
    if getattr(log, "_configured", False):
        return
    log.addFilter(_RequestIdFilter())
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s TRACE [%(request_id)s] %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log._configured = True  # type: ignore[attr-defined]


async def trace_middleware(request: Request, call_next):
    incoming = request.headers.get("X-Request-ID", "")
    # Solo se acepta un ID del cliente si es seguro (evita inyeccion en logs).
    rid = incoming if _SAFE_REQUEST_ID.match(incoming) else uuid.uuid4().hex[:8]
    token = request_id_var.set(rid)
    start = time.perf_counter()
    log.info("HTTP_IN method=%s path=%s", request.method, request.url.path)
    try:
        response = await call_next(request)
        elapsed = (time.perf_counter() - start) * 1000
        log.info("HTTP_OUT status=%s ms=%.1f", response.status_code, elapsed)
        response.headers["X-Request-ID"] = rid
        # Cabeceras defensivas basicas para una API JSON
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response
    finally:
        request_id_var.reset(token)
