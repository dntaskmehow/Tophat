# Tophat BEUSTQ engine · @dntaskmehow

Enhancement layer (does not replace Shark, native dump model, or payload sync).

| Letter | Technique | Module |
|--------|-----------|--------|
| B | Boolean blind (length delta + bisection) | `lib/beustq.py` |
| E | Error-based (EXTRACTVALUE / syntax) | `lib/beustq.py` |
| U | UNION (`qpxzq` / `qzvzq` markers) | `lib/beustq.py` |
| S | Stacked (via tamper + payload_db) | existing runners |
| T | Time blind | `oracle.RTTOracle` + future hook |
| Q | Inline nested SELECT | union/error paths |

## Silent HTTP 200 inspect

Every response passes `lib/silent_inspect.py` while the runner continues.

## WAF tamper

`lib/tamper.py` emits comment-split / case / encoding variants per payload.

## Interactive dump

`--interactive` → `dump | extract | save | continue`  
`--auto-dump` → save and continue without prompt.

Evidence: `BEUSTQ_*.txt`, `TOPHAT_*.txt`, `extract/` under `--dump-dir`.
