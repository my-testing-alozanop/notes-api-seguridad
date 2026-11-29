"""!!! VARIANTE VULNERABLE - SOLO LABORATORIO !!!

Ejecutar SOLO en localhost y con una BD separada:
    APP_DB_PATH=data/vuln.db uvicorn vulnerable.main_vulnerable:app --host 127.0.0.1 --port 8001
"""
from app.main import create_app
from vulnerable.notes_vulnerable import router

app = create_app(notes_router=router, title="Notes API - VARIANTE VULNERABLE (solo laboratorio)")
