"""Autenticacion (JWT) y autorizacion por rol."""
import logging
import sqlite3
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app import config
from app.db import get_db

log = logging.getLogger("app.trace")
_bearer = HTTPBearer(auto_error=False)


def create_token(user_id: int, username: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=config.TOKEN_TTL_MIN),
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALG)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="No autenticado",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    if creds is None:
        log.info("AUTHN_FAIL reason=missing_token")
        raise _unauthorized()
    try:
        # algorithms fijo: impide 'alg: none' y confusion de algoritmos.
        payload = jwt.decode(
            creds.credentials,
            config.JWT_SECRET,
            algorithms=[config.JWT_ALG],
            options={"require": ["exp", "sub"]},
        )
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, ValueError) as exc:
        log.info("AUTHN_FAIL reason=%s", type(exc).__name__)
        raise _unauthorized()

    row = db.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        log.info("AUTHN_FAIL reason=user_not_found sub=%s", user_id)
        raise _unauthorized()
    user = dict(row)
    log.info("AUTHN_OK user=%s id=%s role=%s", user["username"], user["id"], user["role"])
    return user


def require_role(role: str):
    """Dependencia que exige un rol concreto (regla de negocio / RBAC)."""

    def checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] != role:
            log.info("AUTHZ_DENY required_role=%s user=%s role=%s", role, user["username"], user["role"])
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permisos insuficientes")
        log.info("AUTHZ_OK required_role=%s user=%s", role, user["username"])
        return user

    return checker
