"""db.py - the data layer.

Uses Python's built-in sqlite3, so nothing extra to install. One file
(data/results.db) holds every session's results. Every module writes its
findings through add_finding(), so all tools end up in the same shape no
matter what text format they originally produced.
"""
from __future__ import annotations

import datetime
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "results.db")


def connect(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Open (creating the data/ folder if needed) and return a connection."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db(con: sqlite3.Connection) -> None:
    """Create the three tables once. Safe to call every start-up."""
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS sessions(
            id       INTEGER PRIMARY KEY,
            target   TEXT NOT NULL,
            module   TEXT,
            started  TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS authorizations(
            id           INTEGER PRIMARY KEY,
            target       TEXT NOT NULL,
            module       TEXT NOT NULL,
            confirmed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings(
            id         INTEGER PRIMARY KEY,
            session_id INTEGER NOT NULL,
            tool       TEXT,
            host       TEXT,
            port       TEXT,
            name       TEXT,
            severity   TEXT,
            detail     TEXT,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
        );
        """
    )
    con.commit()


def _now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def log_authorization(con: sqlite3.Connection, target: str, module: str) -> int:
    """Record that the user confirmed authorisation for target+module."""
    cur = con.execute(
        "INSERT INTO authorizations(target, module, confirmed_at) VALUES (?,?,?)",
        (target, module, _now()),
    )
    con.commit()
    return cur.lastrowid


def new_session(con: sqlite3.Connection, target: str, module: str = "") -> int:
    cur = con.execute(
        "INSERT INTO sessions(target, module, started) VALUES (?,?,?)",
        (target, module, _now()),
    )
    con.commit()
    return cur.lastrowid


def add_finding(
    con: sqlite3.Connection,
    session_id: int,
    tool: str,
    host: str,
    port: str,
    name: str,
    severity: str,
    detail: str,
) -> int:
    cur = con.execute(
        """INSERT INTO findings
           (session_id, tool, host, port, name, severity, detail)
           VALUES (?,?,?,?,?,?,?)""",
        (session_id, tool, host, port, name, severity, detail),
    )
    con.commit()
    return cur.lastrowid


def get_findings(con: sqlite3.Connection, session_id: int) -> list[dict]:
    rows = con.execute(
        "SELECT * FROM findings WHERE session_id=? ORDER BY id",
        (session_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_session(con: sqlite3.Connection, session_id: int) -> dict | None:
    row = con.execute(
        "SELECT * FROM sessions WHERE id=?", (session_id,)
    ).fetchone()
    return dict(row) if row else None


def list_sessions(con: sqlite3.Connection, limit: int = 20) -> list[dict]:
    """Recent sessions, newest first, each with its finding count."""
    rows = con.execute(
        """SELECT s.id, s.target, s.module, s.started,
                  (SELECT COUNT(*) FROM findings f WHERE f.session_id = s.id)
                  AS findings
           FROM sessions s ORDER BY s.id DESC LIMIT ?""",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def severity_counts(con: sqlite3.Connection, session_id: int) -> dict[str, int]:
    rows = con.execute(
        "SELECT severity, COUNT(*) AS n FROM findings "
        "WHERE session_id=? GROUP BY severity", (session_id,)
    ).fetchall()
    return {r["severity"]: r["n"] for r in rows}
