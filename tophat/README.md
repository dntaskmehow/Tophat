# Tophat

**Attribution: [@dntaskmehow](https://github.com/dntaskmehow)**

Canonical tree: [github.com/dntaskmehow/thetshas/tree/main/master/tophat](https://github.com/dntaskmehow/thetshas/tree/main/master/tophat)

**Tophat is a standalone tool** — not a sqlmap wrapper. It runs its own payload corpus, oracles, **BEUSTQ** engine, and **TophatExtract** HTTP exfil using the same *mental model* as classic sqlmap dumping (**dbs → tables → columns → rows**), implemented entirely in Python.

sqlmap-style CLI flags for familiarity. **No gates** — pass `-u` and run.

## Setup

```bash
cd master/tophat
pip install -r requirements.txt
python3 sync_payloads.py --fresh   # full rebuild of payload_db + SQLite
python3 sync_payloads.py --verify-only
```

After sync, see `PAYLOAD_SYNC.json` for per-category counts (`verify_ok` must be true).

## CLI

Run from `master/tophat/`:

```bash
python3 tophat.py -u 'https://TARGET/page?id=1' --category sqli_hint --stop-on-hit -v

python3 tophat.py -u 'https://TARGET/api/login' --json-login \
  --json-key username --tables --columns --dump --dbms mysql

python3 tophat.py -u 'https://TARGET/sql?id=1' --exfil-full --param id --dump-dir ./tophat_evidence

python3 tophat.py -u 'https://TARGET/' --shark --dump-dir ./tophat_shark_dump

python3 tophat.py -help
```

## Native dump model

| Phase | Engine |
|-------|--------|
| Fingerprint / DBMS | BEUSTQ (error, union, boolean) |
| Databases / schemas | BEUSTQ union + blind |
| Tables / columns | BEUSTQ + `information_schema` unions |
| Row data | BEUSTQ `GROUP_CONCAT` + TophatExtract |

`lib/tophat_dump.py` orchestrates phases and writes `TOPHAT_MERGED_PLAINTEXT.txt`, `TOPHAT_DUMP_SUMMARY.txt`, and evidence under `--dump-dir`.

**`--production`** / **`--exfil-full`**: audit logging, conservative limits, full native dump in one pass. **No external sqlmap binary required.**

## Layout

| Path | Role |
|------|------|
| `tophat.py` | Entry |
| `lib/tophat_dump.py` | Native sqlmap-*style* dump phases |
| `lib/beustq.py` | BEUSTQ SQL engine |
| `lib/extract.py` | TophatExtract |
| `lib/exfil_pipeline.py` | One-shot exfil orchestration |
| `lib/shark.py` | Adaptive category hunter |

## Responsible use

You are responsible for authorization and compliance with applicable laws and contracts.