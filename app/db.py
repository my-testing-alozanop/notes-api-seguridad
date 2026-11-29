"""Persistencia SQLite."""
import os
import sqlite3
from typing import Iterator

from app.config import db_path
from app.passwords import hash_password
from app.seed import LAB_NOTES, LAB_USERS, lab_password

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('user', 'admin'))
);
CREATE TABLE IF NOT EXISTS notes (
    id       INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title    TEXT NOT NULL,
    content  TEXT NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    path = db_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    # check_same_thread=False: FastAPI puede ejecutar la dependencia y el endpoint
    # en hilos distintos del threadpool; cada request usa su propia conexion.
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    conn = connect()
    with conn:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            ids = {}
            for username, role in LAB_USERS:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, hash_password(lab_password(username)), role),
                )
                ids[username] = cur.lastrowid
            for owner, title, content in LAB_NOTES:
                conn.execute(
                    "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
                    (ids[owner], title, content),
                )
    conn.close()


def get_db() -> Iterator[sqlite3.Connection]:
    """Dependencia FastAPI: una conexion por solicitud."""
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()
