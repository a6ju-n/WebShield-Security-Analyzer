"""Administrative actions use explicit transactions and fixed SQL."""
import json
from . import db


def active():
    with db._connect() as conn:
        row = conn.execute("SELECT name FROM model_versions WHERE state='active'").fetchone()
        return row["name"] if row else "V3.1"


def rule_for(host):
    with db._connect() as conn:
        row = conn.execute("SELECT policy FROM domain_rules WHERE host=?", (host.lower().rstrip("."),)).fetchone()
        return row["policy"] if row else None


def record(conn, uid, action):
    conn.execute("INSERT INTO activity_logs(actor,action) VALUES(?,?)", (uid,action))


def overview(page):
    with db._connect() as c:
        return dict(users=c.execute("""SELECT u.id,username,role,disabled,count(s.id) AS n
                    FROM users u LEFT JOIN scans s ON u.id=s.user_id GROUP BY u.id ORDER BY u.id LIMIT 100 OFFSET ?""",
                    ((page-1)*100,)).fetchall(),
                    logs=c.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 100").fetchall(),
                    rules=c.execute("SELECT * FROM domain_rules ORDER BY host").fetchall(),
                    versions=c.execute("SELECT * FROM model_versions ORDER BY created_at DESC").fetchall(),
                    total=c.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
                    verified=c.execute("SELECT COUNT(*) FROM feedback WHERE status='approved'").fetchone()[0],
                    current=active(), page=page)


def manage(uid, action, target):
    with db._connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if not c.execute("SELECT 1 FROM users WHERE id=? AND role='admin' AND disabled=0",(uid,)).fetchone():
            raise ValueError("Administrator access required")
        if action in ("enable","disable"):
            if not c.execute("UPDATE users SET disabled=? WHERE id=? AND role='user'",
                             (int(action=="disable"),int(target))).rowcount:
                raise ValueError("Select an existing regular user")
        elif action in ("allow","block","remove"):
            from scanner.security_checks import HOST_RE
            target = target.strip().lower().rstrip(".")
            if "." not in target or not HOST_RE.fullmatch(target):
                raise ValueError("Enter a hostname only")
            if action == "remove":
                c.execute("DELETE FROM domain_rules WHERE host=?",(target,))
            else:
                c.execute("INSERT OR REPLACE INTO domain_rules(host,policy,reviewer) VALUES(?,?,?)",
                          (target,action,uid))
        elif action == "activate":
            row = c.execute("SELECT * FROM model_versions WHERE name=? AND state IN ('validated','previous')",
                            (target,)).fetchone()
            if not row:
                raise ValueError("Choose a validated or previously active version")
            if target != "V3.1":
                from ML.retraining import verify_candidate
                verify_candidate(target,row["digest"])
            c.execute("UPDATE model_versions SET state='previous' WHERE state='active'")
            c.execute("UPDATE model_versions SET state='active' WHERE name=?",(target,))
            c.execute("INSERT INTO retraining_history(version,action,actor) VALUES(?, 'activate', ?)",(target,uid))
        elif action == "purge":
            c.execute("DELETE FROM activity_logs WHERE created_at < datetime('now','-90 days')")
        else:
            raise ValueError("Unknown action")
        record(c,uid,action + (" user " + target if action in ("enable","disable") else ""))


def register_baseline():
    from pathlib import Path
    cfg = Path(__file__).resolve().parents[1] / "ML/models/production/manifest.json"
    if cfg.exists():
        metrics = json.loads(cfg.read_text())["validation"]
        with db._connect() as c:
            c.execute("INSERT OR IGNORE INTO model_versions(name,metrics,state) VALUES('V3.1',?,'active')",
                      (json.dumps({k:round(metrics[k],5) for k in ('recall','fpr','f1')}),))

