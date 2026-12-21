import sqlite3
from pathlib import Path

DB_PATH = Path.home() / ".vortex" / "vortex.db"

def connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def initialize_db():
    with connection() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, filename TEXT, path TEXT, sha256 TEXT, size_bytes INTEGER, risk_score INTEGER, severity TEXT, status TEXT, reasons TEXT, scanned_at TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS quarantine (id INTEGER PRIMARY KEY, original_path TEXT, stored_path TEXT, sha256 TEXT, created_at TEXT, active INTEGER DEFAULT 1)")

def save_scan(result):
    with connection() as conn:
        conn.execute("INSERT INTO scans (filename,path,sha256,size_bytes,risk_score,severity,status,reasons,scanned_at) VALUES (?,?,?,?,?,?,?,?,?)", (result.get("filename"), result.get("path", ""), result.get("sha256"), result.get("size_bytes"), result.get("risk_score"), result.get("severity"), result.get("status"), result.get("reasons"), result.get("scanned_at")))

def get_history(limit=200):
    with connection() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]

def add_quarantine(original_path, stored_path, digest, created_at):
    with connection() as conn:
        cursor = conn.execute("INSERT INTO quarantine (original_path,stored_path,sha256,created_at,active) VALUES (?,?,?,?,1)", (original_path, stored_path, digest, created_at))
        return cursor.lastrowid

def get_quarantine():
    with connection() as conn:
        rows = conn.execute("SELECT * FROM quarantine WHERE active=1 ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]

def deactivate_quarantine(item_id):
    with connection() as conn:
        conn.execute("UPDATE quarantine SET active=0 WHERE id=?", (item_id,))

def get_quarantine_item(item_id):
    with connection() as conn:
        row = conn.execute("SELECT * FROM quarantine WHERE id=? AND active=1", (item_id,)).fetchone()
    return dict(row) if row else None
