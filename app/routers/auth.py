import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from app.db import get_db
from app.passwords import verify_password
from app.security import create_token, get_current_user

router = APIRouter(tags=["auth"])
log = logging.getLogger("app.trace")


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    username: str
    role: str


@router.post("/auth/login", response_model=TokenOut)
def login(body: LoginIn, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (body.username,),
    ).fetchone()
    if row is None or not verify_password(body.password, row["password_hash"]):
        # %r escapa saltos de linea: evita inyeccion en logs
        log.info("LOGIN_FAIL username=%r", body.username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales invalidas")
    log.info("LOGIN_OK user=%s", row["username"])
    return TokenOut(access_token=create_token(row["id"], row["username"], row["role"]))


@router.get("/auth/me", response_model=UserOut)
def me(user: dict = Depends(get_current_user)):
    return user
