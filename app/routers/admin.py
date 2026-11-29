"""Operaciones protegidas por rol (solo admin)."""
import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Path, Response, status

from app.db import get_db
from app.security import require_role

router = APIRouter(tags=["admin"])
log = logging.getLogger("app.trace")


@router.get("/admin/users")
def list_users(admin: dict = Depends(require_role("admin")), db: sqlite3.Connection = Depends(get_db)):
    return [dict(r) for r in db.execute("SELECT id, username, role FROM users ORDER BY id")]


@router.delete("/admin/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int = Path(gt=0),
    admin: dict = Depends(require_role("admin")),
    db: sqlite3.Connection = Depends(get_db),
):
    # Regla de negocio: un administrador no puede eliminarse a si mismo
    if user_id == admin["id"]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Un administrador no puede eliminarse a si mismo")
    cur = db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Usuario no encontrado")
    log.info("ADMIN_DELETE_USER target=%s by=%s", user_id, admin["username"])
    return Response(status_code=status.HTTP_204_NO_CONTENT)
