"""Recursos /notes - VERSION CORREGIDA.

Correcciones respecto de vulnerable/notes_vulnerable.py:
  * DEF-01 (BOLA/IDOR): GET/DELETE /notes/{id} verifican que la nota pertenezca al solicitante.
  * DEF-02 (SQLi): /notes/search usa consulta parametrizada y escapa comodines LIKE.
"""
import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status

from app.db import get_db
from app.schemas import NoteIn, NoteOut
from app.security import get_current_user

router = APIRouter(tags=["notes"])
log = logging.getLogger("app.trace")


def _get_owned_note(db: sqlite3.Connection, note_id: int, user: dict) -> dict:
    """Punto unico de verificacion de propiedad (control BOLA)."""
    row = db.execute(
        "SELECT id, owner_id, title, content FROM notes WHERE id = ?", (note_id,)
    ).fetchone()
    if row is None or row["owner_id"] != user["id"]:
        # 404 (no 403) para no revelar que el recurso ajeno existe
        log.info("AUTHZ_DENY resource=note id=%s requester=%s", note_id, user["id"])
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Nota no encontrada")
    log.info("AUTHZ_OK resource=note id=%s owner=%s requester=%s", note_id, row["owner_id"], user["id"])
    return dict(row)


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
    # DEF-02 corregido: parametros enlazados + escape de comodines de LIKE
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = db.execute(
        "SELECT id, owner_id, title, content FROM notes "
        "WHERE owner_id = ? AND title LIKE ? ESCAPE '\\' ORDER BY id",
        (user["id"], f"%{escaped}%"),
    ).fetchall()
    return [dict(r) for r in rows]


@router.get("/notes/{note_id}", response_model=NoteOut)
def get_note(
    note_id: int = Path(gt=0),
    user: dict = Depends(get_current_user),
    db: sqlite3.Connection = Depends(get_db),
):
    return _get_owned_note(db, note_id, user)  # DEF-01 corregido


@router.delete("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_note(
    note_id: int = Path(gt=0),
    user: dict = Depends(get_current_user),
    db: sqlite3.Connection = Depends(get_db),
):
    _get_owned_note(db, note_id, user)  # DEF-01 corregido
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
