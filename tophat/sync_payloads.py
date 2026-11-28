#!/usr/bin/env python3
"""Copy 0DPayloads + years23-26 into Tophat payload_db — originals untouched. written By: dntaskmehow"""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_PRIMARY = ROOT.parent / "0DPayloads"
SRC_A1 = ROOT.parent / "A1" / "0DPayloads"
YEARS = ROOT.parent / "0DP-years23-26"
DB_DIR = ROOT / "payload_db"
DB_FILE = ROOT / "data" / "tophat.sqlite"
REPORT = ROOT / "PAYLOAD_SYNC.json"


def _sources() -> list[Path]:
    out = []
    if SRC_PRIMARY.is_dir():
        out.append(SRC_PRIMARY)
    if SRC_A1.is_dir() and SRC_A1.resolve() != SRC_PRIMARY.resolve():
        out.append(SRC_A1)
    return out


def _find_category_jsons() -> list[Path]:
    seen: set[str] = set()
    found: list[Path] = []
    for base in _sources():
        for src_json in sorted(base.glob("*/*_250.json")):
            cat = src_json.parent.name
            if cat in seen:
                continue
            seen.add(cat)
            found.append(src_json)
    return found


def _sync_years_rollup(src_json: Path, conn: sqlite3.Connection) -> tuple[str, int]:
    data = json.loads(src_json.read_text(encoding="utf-8"))
    cat = data["category"]
    dest = DB_DIR / cat
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_json, dest / src_json.name)
    n = 0
    for row in data.get("payloads", []):
        pid = row["id"]
        (dest / f"{pid}.payload").write_text(row["payload"] + "\n", encoding="utf-8")
        conn.execute(
            "INSERT INTO payloads(category, pid, title, raw) VALUES (?,?,?,?)",
            (cat, pid, row.get("title", ""), row["payload"]),
        )
        n += 1
    return cat, n


def _sync_json_category(src_json: Path, conn: sqlite3.Connection) -> tuple[str, int]:
    cat = src_json.parent.name
    dest = DB_DIR / cat
    dest.mkdir(parents=True, exist_ok=True)
    stem = src_json.stem
    for ext in (".json", ".txt", ".py", ".sh", ".rb", ".go", ".rs"):
        s = src_json.parent / f"{stem}{ext}"
        if s.exists():
            shutil.copy2(s, dest / f"{stem}{ext}")
    data = json.loads(src_json.read_text(encoding="utf-8"))
    n = 0
    for row in data.get("payloads", []):
        (dest / f"{row['id']}.payload").write_text(row["payload"] + "\n", encoding="utf-8")
        conn.execute(
            "INSERT INTO payloads(category, pid, title, raw) VALUES (?,?,?,?)",
            (cat, row["id"], row.get("title", ""), row["payload"]),
        )
        n += 1
    return cat, n


def _copy_manifests() -> None:
    for base in _sources():
        manifest = base / "MANIFEST.json"
        if manifest.is_file():
            shutil.copy2(manifest, DB_DIR / f"_manifest_{base.name}.json")


def verify(conn: sqlite3.Connection | None = None) -> dict:
    own = conn is None
    if own:
        conn = sqlite3.connect(DB_FILE)
    db_counts = dict(conn.execute("SELECT category, COUNT(*) FROM payloads GROUP BY category"))
    expected: dict[str, int] = {}
    for src_json in _find_category_jsons():
        data = json.loads(src_json.read_text(encoding="utf-8"))
        expected[src_json.parent.name] = len(data.get("payloads", []))
    roll = YEARS / "tophat_rollups"
    if roll.is_dir():
        for src_json in sorted(roll.glob("years23_26_*.json")):
            data = json.loads(src_json.read_text(encoding="utf-8"))
            expected[data["category"]] = len(data.get("payloads", []))
    mismatches = []
    for cat in sorted(set(expected) | set(db_counts)):
        e, d = expected.get(cat, 0), db_counts.get(cat, 0)
        if e != d:
            mismatches.append({"category": cat, "expected": e, "sqlite": d})
    missing_files = 0
    for cat, pid in conn.execute("SELECT category, pid FROM payloads"):
        if not (DB_DIR / cat / f"{pid}.payload").is_file():
            missing_files += 1
    total = conn.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
    if own:
        conn.close()
    return {
        "ok": not mismatches and missing_files == 0,
        "total_payloads": total,
        "categories": len(db_counts),
        "mismatches": mismatches,
        "missing_payload_files": missing_files,
        "per_category": db_counts,
    }


def sync(*, clean_db_dir: bool = False) -> int:
    if clean_db_dir and DB_DIR.exists():
        shutil.rmtree(DB_DIR)
    DB_DIR.mkdir(parents=True, exist_ok=True)
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_FILE)
    conn.executescript(
        """
        DROP TABLE IF EXISTS payloads;
        CREATE TABLE payloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            pid TEXT NOT NULL,
            title TEXT,
            raw TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cat ON payloads(category);
        """
    )
    per_cat: dict[str, int] = {}
    for src_json in _find_category_jsons():
        cat, n = _sync_json_category(src_json, conn)
        per_cat[cat] = n
    if YEARS.is_dir():
        roll = YEARS / "tophat_rollups"
        years_json = YEARS / "payloads.json"
        if years_json.is_file():
            shutil.copy2(years_json, DB_DIR / "_years23_26_payloads.json")
        for src_json in sorted(roll.glob("years23_26_*.json")):
            cat, n = _sync_years_rollup(src_json, conn)
            per_cat[cat] = n
    conn.commit()
    report = verify(conn)
    conn.close()

    _copy_manifests()
    meta = {
        "author": "dntaskmehow",
        "sources": [str(p) for p in _sources()],
        "years": str(YEARS),
        "per_category": per_cat,
        **report,
    }
    REPORT.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    (ROOT / "PAYLOAD_SYNC.txt").write_text(
        f"synced_categories={len(per_cat)}\n"
        f"total_payloads={report['total_payloads']}\n"
        f"verify_ok={report['ok']}\n"
        f"db={DB_FILE}\n"
        f"payload_db={DB_DIR}\n",
        encoding="utf-8",
    )
    return int(report["total_payloads"])


if __name__ == "__main__":
    if "--verify-only" in sys.argv:
        if not DB_FILE.is_file():
            print("No database — run sync first", file=sys.stderr)
            sys.exit(2)
        rep = verify()
        print(json.dumps(rep, indent=2))
        sys.exit(0 if rep["ok"] else 1)
    n = sync(clean_db_dir="--fresh" in sys.argv)
    rep = verify()
    print(f"Synced {n} payloads -> {DB_DIR} and {DB_FILE} (verify_ok={rep['ok']})")
    if not rep["ok"]:
        sys.exit(1)