"""SQLite persistence: scan history + community scam reports."""
import sqlite3
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "instance" / "scamshield.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT    DEFAULT (datetime('now','localtime')),
    source     TEXT    NOT NULL,          -- 'text' | 'image' | 'link'
    preview    TEXT    NOT NULL,          -- first 200 chars of the message
    risk_score INTEGER NOT NULL,
    level      TEXT    NOT NULL,          -- low | medium | high
    category   TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT    DEFAULT (datetime('now','localtime')),
    kind       TEXT    NOT NULL,          -- 'phone' | 'domain'
    value      TEXT    NOT NULL,
    note       TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_value ON reports(value);
"""


def connect():
    DB_PATH.parent.mkdir(exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with closing(connect()) as con:
        con.executescript(SCHEMA)


def save_scan(source, text, result):
    with closing(connect()) as con, con:
        con.execute("INSERT INTO scans(source, preview, risk_score, level, category) VALUES (?,?,?,?,?)",
                    (source, text[:200], result["risk_score"], result["level"], result["category"]))


def history(limit=20):
    with closing(connect()) as con:
        return [dict(r) for r in con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))]


def clear_history():
    with closing(connect()) as con, con:
        con.execute("DELETE FROM scans")


def stats():
    with closing(connect()) as con:
        total = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        by_level = {r["level"]: r["n"] for r in con.execute("SELECT level, COUNT(*) n FROM scans GROUP BY level")}
        by_cat = [dict(r) for r in con.execute(
            "SELECT category, COUNT(*) n FROM scans WHERE level!='low' GROUP BY category ORDER BY n DESC LIMIT 6")]
        reports = con.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        top = [dict(r) for r in con.execute(
            "SELECT kind, value, COUNT(*) n FROM reports GROUP BY kind, value ORDER BY n DESC LIMIT 5")]
    return {"total_scans": total, "by_level": by_level, "by_category": by_cat,
            "total_reports": reports, "top_reported": top}


def add_report(kind, value, note=""):
    with closing(connect()) as con, con:
        con.execute("INSERT INTO reports(kind, value, note) VALUES (?,?,?)", (kind, value, note[:200]))


def report_count(value):
    with closing(connect()) as con:
        return con.execute("SELECT COUNT(*) FROM reports WHERE value=?", (value,)).fetchone()[0]
