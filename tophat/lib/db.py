from __future__ import annotations

import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "tophat.sqlite"

CATEGORIES = [
    "lfi_traversal",
    "cmdi_quote_wrap",
    "ssti_math",
    "ssti_el",
    "sqli_hint",
    "json_injection_lite",
    "jndi_inject",
    "deser_rce",
    "xxe_probe",
    "ssrf_cloud",
    "fileupload_rce",
    "years23_26_cmdi",
    "years23_26_deser_probe",
    "years23_26_fileupload",
    "years23_26_graphql",
    "years23_26_jndi_probe",
    "years23_26_jwt",
    "years23_26_lfi",
    "years23_26_prompt_probe",
    "years23_26_sqli",
    "years23_26_ssrf",
    "years23_26_ssti",
    "years23_26_xss",
    "years23_26_xxe",
]


def connect() -> sqlite3.Connection:
    if not DB.exists():
        raise FileNotFoundError(f"Missing {DB} — run: python3 master/tophat/sync_payloads.py")
    return sqlite3.connect(DB)


def list_categories() -> list[str]:
    conn = connect()
    rows = conn.execute("SELECT DISTINCT category FROM payloads ORDER BY category").fetchall()
    conn.close()
    return [r[0] for r in rows] or CATEGORIES


def load_category(category: str, limit: int = 0) -> list[tuple[str, str, str]]:
    conn = connect()
    q = "SELECT pid, title, raw FROM payloads WHERE category=? ORDER BY id"
    if limit:
        q += f" LIMIT {int(limit)}"
    rows = conn.execute(q, (category,)).fetchall()
    conn.close()
    return rows


def count_category(category: str) -> int:
    conn = connect()
    n = conn.execute("SELECT COUNT(*) FROM payloads WHERE category=?", (category,)).fetchone()[0]
    conn.close()
    return int(n)