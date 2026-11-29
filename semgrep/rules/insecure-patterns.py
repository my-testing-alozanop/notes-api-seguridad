# Casos de prueba de las reglas propias. Ejecutar:  semgrep --test semgrep/rules
# "ruleid:" = la linea siguiente DEBE ser detectada (incumple la regla)
# "ok:"     = la linea siguiente NO debe ser detectada (cumple la regla)
import sqlite3

import jwt


def search_handler(db: sqlite3.Connection, user_input: str):
    """user_input simula un valor que llega del cliente HTTP."""
    # ruleid: python-sqli-string-built-query
    db.execute(f"SELECT * FROM notes WHERE title LIKE '%{user_input}%'")

    # ruleid: python-sqli-string-built-query
    db.execute("SELECT * FROM notes WHERE title = '" + user_input + "'")

    # ruleid: python-sqli-string-built-query
    db.execute("SELECT * FROM notes WHERE title = '{}'".format(user_input))

    # ruleid: python-sqli-string-built-query
    db.execute("SELECT * FROM notes WHERE title = '%s'" % user_input)

    sql = f"SELECT * FROM notes WHERE title = '{user_input}'"
    # ruleid: python-sqli-string-built-query
    db.execute(sql)

    # ruleid: python-sqli-string-built-query
    db.execute(
        f"SELECT * FROM notes "
        f"WHERE title LIKE '%{user_input}%'"
    ).fetchall()

    # ok: python-sqli-string-built-query
    db.execute("SELECT * FROM notes WHERE title = ?", (user_input,))

    # ok: python-sqli-string-built-query
    db.execute(
        "SELECT * FROM notes "
        "WHERE title LIKE ? ESCAPE '\\'",
        (f"%{user_input}%",),
    )


def auth_handler(token: str):
    # ruleid: pyjwt-decode-without-signature-verification
    jwt.decode(token, options={"verify_signature": False})

    # ok: pyjwt-decode-without-signature-verification
    jwt.decode(token, "secret", algorithms=["HS256"], options={"require": ["exp"]})
