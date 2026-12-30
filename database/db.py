"""SQLite storage for WebShield scan history."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webshield.db")


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                final_url TEXT,
                hostname TEXT,
                score INTEGER NOT NULL,
                risk TEXT NOT NULL,
                phishing_score INTEGER,
                phishing_level TEXT,
                status_code INTEGER,
                passed INTEGER, warnings INTEGER, failed INTEGER,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL,
            password_hash TEXT NOT NULL, phone TEXT, expires_at INTEGER)""")
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
        if "expires_at" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN expires_at INTEGER")
        if "phone" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN phone TEXT")
        if "user_id" not in {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}:
            conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER REFERENCES users(id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_owner ON scans(user_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at)")


def create_user(username, password_hash, phone, *, expires_at=None):
    with _connect() as conn:
        return conn.execute(
            "INSERT INTO users(username, password_hash, phone, expires_at) VALUES (?, ?, ?, ?)",
            (username, password_hash, phone, expires_at)).lastrowid


def find_user(username):
    with _connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def save_scan(user_id, r):
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO scans (user_id, url, final_url, hostname, score, risk, phishing_score,
               phishing_level, status_code, passed, warnings, failed, result_json, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (user_id, r["url"], r["final_url"], r["hostname"], r["score"], r["risk"],
             r["phishing"]["score"], r["phishing"]["level"], r["status_code"],
             r["passed"], r["warnings"], r["failed"], json.dumps(r),
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        return cur.lastrowid


def get_scan(user_id, scan_id):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE user_id = ? AND id = ?", (user_id, scan_id)).fetchone()
    if not row:
        return None
    scan = dict(row)
    scan["result"] = json.loads(scan.pop("result_json"))
    return scan


def list_scans(user_id, search="", risk="", limit=200):
    sql, params = "SELECT * FROM scans WHERE user_id = ?", [user_id]
    if search:
        sql += " AND url LIKE ?"
        params.append(f"%{search}%")
    if risk in ("Low", "Medium", "High"):
        sql += " AND risk = ?"
        params.append(risk)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with _connect() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def get_stats(user_id):
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,)).fetchone()[0]
        avg = conn.execute("SELECT AVG(score) FROM scans WHERE user_id = ?", (user_id,)).fetchone()[0]
        rows = conn.execute("SELECT risk, COUNT(*) AS n FROM scans WHERE user_id = ? GROUP BY risk", (user_id,)).fetchall()
    counts = {"Low": 0, "Medium": 0, "High": 0}
    counts.update({r["risk"]: r["n"] for r in rows})
    return {"total": total, "avg_score": round(avg) if avg is not None else 0, "risk_counts": counts}


def delete_scan(user_id, scan_id):
    with _connect() as conn:
        conn.execute("DELETE FROM scans WHERE user_id = ? AND id = ?", (user_id, scan_id))


def clear_scans(user_id):
    with _connect() as conn:
        conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
