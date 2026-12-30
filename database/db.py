"""SQLite storage for WebShield scan history."""
import json
import os
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webshield.db")


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def backup_before_migration():
    """Preserve an existing SQLite database before adding roles and feedback."""
    if not os.path.isfile(DB_PATH) or not os.path.getsize(DB_PATH):
        return
    with closing(sqlite3.connect(DB_PATH)) as source:
        columns = {r[1] for r in source.execute("PRAGMA table_info(users)")}
        feedback = source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='feedback'").fetchone()
        if "role" in columns and feedback and "disabled" in columns and source.execute("PRAGMA user_version").fetchone()[0] >= 2:
            return
        name = str(DB_PATH) + ".backup-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        with closing(sqlite3.connect(name)) as target:
            source.backup(target)


def init_db():
    backup_before_migration()
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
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
        if "role" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin'))")
        conn.execute("""CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY,
            url TEXT NOT NULL,
            proposed_label INTEGER NOT NULL CHECK(proposed_label IN (0,1)),
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            reviewed_at TEXT,
            reviewer_id INTEGER REFERENCES users(id),
            UNIQUE(url, proposed_label)
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status,id)")
        if "disabled" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER DEFAULT 0 NOT NULL")
        conn.execute("""CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY, actor INTEGER REFERENCES users(id), action TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS domain_rules (
            host TEXT PRIMARY KEY, policy TEXT CHECK(policy IN ('allow','block')) NOT NULL,
            reviewer INTEGER REFERENCES users(id), updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS model_versions (
            name TEXT PRIMARY KEY, metrics TEXT NOT NULL, state TEXT NOT NULL,
            digest TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS retraining_history (
            id INTEGER PRIMARY KEY, version TEXT REFERENCES model_versions(name),
            action TEXT NOT NULL, actor INTEGER REFERENCES users(id), created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_active ON model_versions(state) WHERE state='active'")
        conn.execute("PRAGMA user_version=2")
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



def is_admin(user_id):
    with _connect() as conn:
        row = conn.execute("SELECT role FROM users WHERE id=? AND disabled=0", (user_id,)).fetchone()
        return bool(row and row["role"] == "admin")


def promote_admin(username):
    """Called only by the local Flask CLI, never by a web registration form."""
    with _connect() as conn:
        return conn.execute("UPDATE users SET role='admin' WHERE username=? AND expires_at IS NULL",
                            (username,)).rowcount == 1


def submit_feedback(url, label):
    with _connect() as conn:
        return conn.execute("INSERT OR IGNORE INTO feedback(url,proposed_label) VALUES (?,?)",
                            (url, label)).rowcount == 1


def list_feedback(page=1):
    with _connect() as conn:
        return conn.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT 200 OFFSET ?", ((page-1)*200,)).fetchall()


def review_feedback(feedback_id, reviewer_id, decision):
    if decision not in ("approved", "rejected"):
        raise ValueError("Invalid decision")
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM feedback WHERE id=? AND status='pending'", (feedback_id,)).fetchone()
        if not row:
            return False
        if decision == "approved":
            conflict = conn.execute("""SELECT 1 FROM feedback
                WHERE url=? AND proposed_label!=? AND status='approved'""",
                (row["url"], row["proposed_label"])).fetchone()
            if conflict:
                return False
        return conn.execute("""UPDATE feedback SET status=?,reviewer_id=?,reviewed_at=CURRENT_TIMESTAMP
            WHERE id=? AND status='pending'""", (decision, reviewer_id, feedback_id)).rowcount == 1
