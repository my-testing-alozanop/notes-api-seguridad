# =====================================================================
# !!! VARIANTE VULNERABLE - SOLO LABORATORIO - NO DESPLEGAR !!!
# Defectos intencionales:
#   DEF-01 (BOLA/IDOR, OWASP API1:2023): GET/DELETE /notes/{id} no verifican el dueno.
#   DEF-02 (Inyeccion SQL, CWE-89): /notes/search concatena la entrada en el SQL.
# La version corregida esta en app/routers/notes.py
# =====================================================================
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status

from app.db import get_db
from app.schemas import NoteIn, NoteOut
from app.security import get_current_user

router = APIRouter(tags=["notes (VULNERABLE)"])


@router.get("/notes", response_model=list[NoteOut])
def list_my_notes(user: dict = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT id, owner_id, title, content FROM notes WHERE owner_id = ? ORDER BY id",
        (user["id"],),
    ).fetchall()
    return [dict(r) for r in rows]


@router.post("/notes", response_model=NoteOut, status_code=status.HTTP_201_CREATED)
def create_note(body: NoteIn, user: dict = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    cur = db.execute(
        "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
        (user["id"], body.title, body.content),
    )
    db.commit()
    return {"id": cur.lastrowid, "owner_id": user["id"], "title": body.title, "content": body.content}


@router.get("/notes/search", response_model=list[NoteOut])
def search_notes(
    q: str = Query(min_length=1, max_length=100),
    user: dict = Depends(get_current_user),
    db: sqlite3.Connection = Depends(get_db),
):
    # DEF-02: la entrada del cliente se interpola directamente en la sentencia SQL
    rows = db.execute(
        f"SELECT id, owner_id, title, content FROM notes "
        f"WHERE owner_id = {user['id']} AND title LIKE '%{q}%' ORDER BY id"
    ).fetchall()
    return [dict(r) for r in rows]


@router.get("/notes/{note_id}", response_model=NoteOut)
def get_note(
    note_id: int = Path(gt=0),
    user: dict = Depends(get_current_user),
    db: sqlite3.Connection = Depends(get_db),
):
    # DEF-01: se busca solo por id; no se compara owner_id con el usuario autenticado
    row = db.execute("SELECT id, owner_id, title, content FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Nota no encontrada")
    return dict(row)


@router.delete("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_note(
    note_id: int = Path(gt=0),
    user: dict = Depends(get_current_user),
    db: sqlite3.Connection = Depends(get_db),
):
    # DEF-01: cualquier usuario autenticado puede borrar cualquier nota
    cur = db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Nota no encontrada")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
