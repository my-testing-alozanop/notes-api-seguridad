"""Punto de entrada de la API.

Ejecutar:  uvicorn app.main:app --host 127.0.0.1 --port 8000
"""
import os
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI

from app.db import init_db
from app.routers import admin, auth, notes
from app.tracing import setup_logging, trace_middleware


def create_app(notes_router: APIRouter | None = None, title: str = "Notes API (corregida)") -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        init_db()
        yield

    setup_logging()
    # APP_ENABLE_DOCS=false desactiva /docs, /redoc y /openapi.json (recomendado en produccion;
    # ZAP reporta alertas de cabeceras en la pagina Swagger UI que se carga desde un CDN).
    docs_on = os.environ.get("APP_ENABLE_DOCS", "true").lower() == "true"
    application = FastAPI(
        title=title,
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_on else None,
        redoc_url="/redoc" if docs_on else None,
        openapi_url="/openapi.json" if docs_on else None,
    )
    application.middleware("http")(trace_middleware)
    application.include_router(auth.router)
    application.include_router(notes_router or notes.router)
    application.include_router(admin.router)

    @application.get("/", tags=["meta"])
    def root():
        return {"service": title}

    @application.get("/health", tags=["meta"])
    def health():
        return {"status": "ok"}

    return application


app = create_app()
