<div align="center">
  <img src="tophat/lib/tophat.png" alt="Tophat Banner" width="100%">
  <h1>🎩 Tophat</h1>
</div>

<div align="center">
  
> #### 👩‍💻⬆️ For details about v2.2 coming soon, please refer to the bottom of the page. 
### Payload-driven web security testing, evidence capture, and SQLi research

**A standalone Python CLI for authorized testing and controlled lab validation.**

[Quick start](#-quick-start) · [Command cheat sheet](#-command-cheat-sheet) · [Architecture](#-how-it-works) · [Safety](#-authorization-and-safe-use)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat)](LICENSE)
[![HTTPX](https://img.shields.io/badge/httpx-HTTP%20client-5A45FF?style=flat)](tophat/requirements.txt)

</div>

---

## What is Tophat?
Leave a ⭐ if this worked for you as it shows other's Tophat's validity and I love the support!

Tophat is a command-line Python based project that loads categorized payloads, sends controlled HTTP requests, evaluates responses, and can save findings and run evidence. Its SQL injection components include the **BEUSTQ** technique family and a native dump/extraction workflow; its adaptive **Shark** mode can pivot through configured categories and methods.

The repository currently contains the application under [`tophat/`](tophat/), along with payload synchronization utilities, tests/lab helpers. Tophat is under active development; flags, supported payload categories, and behavior can change. Run `python3 tophat.py -help` from the application directory for the authoritative CLI help for your checkout.

> **Use only on systems you own or have explicit written permission to assess.** Tophat can send SQL injection test inputs and may retrieve data when extraction features are enabled. Read [Authorization and safe use](#-authorization-and-safe-use) before running it.

## Contents

- [Highlights](#-highlights)
- [Quick start](#-quick-start)
- [How it works](#-how-it-works)
- [Modes and techniques](#-modes-and-techniques)
- [Command cheat sheet](#-command-cheat-sheet)
- [Configuration reference](#️-configuration-reference)
- [Evidence and outputs](#-evidence-and-outputs)
- [Payload corpus](#-payload-corpus)
- [Local lab and validation](#-local-lab-and-validation)
- [Project layout](#-project-layout)
- [Troubleshooting](#-troubleshooting)
- [Authorization and safe use](#-authorization-and-safe-use)
- [Contributing](#-contributing)
- [License and attribution](#-license-and-attribution)

## ✨ Highlights

- **Category-based testing:** Select a payload category explicitly, or browse categories with the terminal interface.
- **Multiple request shapes:** Supports GET and POST form data, custom headers/cookies, proxy configuration, and a JSON login probe mode.
- **Response analysis:** Collects response status/timing and evidence signals; a silent-inspection layer can observe responses while normal probing continues.
- **BEUSTQ research engine:** Boolean, error, UNION, stacked, time-based, and inline-query technique components are documented in [`tophat/Techniques.md`](tophat/Techniques.md). Availability/coverage varies by technique and target behavior.
- **Native extraction workflow:** BEUSTQ and TophatExtract are orchestrated through a sqlmap-style phase model; no external sqlmap binary is required.
- **Adaptive Shark mode:** A higher-level mode that pivots between categories/methods, records candidate results, and may proceed to native dump phases when configured.
- **Evidence-oriented runs:** Optional hit records, audit events, JSON output, and plaintext summaries are written to a chosen output directory.
- **Local payload corpus:** Payload synchronization creates a SQLite index and per-payload files while leaving source corpus directories untouched.
- **Rate and request controls:** Configure request pacing, maximum payloads, timeout, proxy, and optional early stop.

## 🚀 Quick start

### 1. Requirements

- Python 3 (Python 3.10 or newer recommended).
- `pip` and network access when testing a non-local service.
- A payload corpus. The repository includes `payload_db/` and `data/` artifacts; synchronization can rebuild these from recognized sibling source directories if you have them.

### 2. Install dependencies

```bash
git clone https://github.com/dntaskmehow/Tophat.git
cd Tophat/tophat
python3 -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For development/test dependencies, install `requirements-dev.txt` instead (it includes the runtime requirements and pytest):

```bash
python -m pip install -r requirements-dev.txt
```

### 3. Check the corpus and CLI

```bash
python3 tophat.py -help
python3 tophat.py --list-categories --no-banner
python3 sync_payloads.py --verify-only
```

If verification reports that the database is missing or out of sync, see [Payload corpus](#-payload-corpus). Rebuilding requires the source payload directories described there.

### 4. Start with your first dry run.

Use a category that appears in `--list-categories`; `--dry-run` reports the number of loaded payloads without sending requests:

```bash
 python3 tophat.py \
  -u 'http://YOURTARGET.com/ql?id=1' \
  --category sqli_hint \
 -v \
--dry-run
```

For an actual request test, use the [included localhost-only lab](#-local-lab-and-validation), or another target you are explicitly authorized to assess. Do not copy a lab URL pattern and substitute an unrelated public host.

## 🧭 How it works

### Typical probe flow

```mermaid
flowchart TD
    A[Operator selects authorized URL and test scope] --> B{Payload data available?}
    B -- No --> C[Sync or validate the local payload corpus]
    C --> D[Choose category, JSON mode, TUI, or Shark]
    B -- Yes --> D
    D --> E[Build request with method, parameter, headers, pacing]
    E --> F[Send bounded test requests]
    F --> G[Inspect status, timing, response signals]
    G --> H{Candidate finding?}
    H -- No --> I[Summarize run; optionally export JSON]
    H -- Yes --> J[Record hit and supporting evidence]
    J --> K{Explicitly enabled extraction?}
    K -- No --> I
    K -- Yes --> L[Run configured native BEUSTQ / TophatExtract phases]
    L --> M[Write summary and evidence under output directory]
```

### Payload synchronization flow

```mermaid
flowchart LR
    A[Recognized source corpus folders] --> B[Read category JSON and rollups]
    B --> C[Copy category files into payload_db]
    B --> D[Rebuild data/tophat.sqlite]
    C --> E[Check counts and payload files]
    D --> E
    E --> F[Write PAYLOAD_SYNC.json and PAYLOAD_SYNC.txt]
```

### Native dump phases

The dump model is intended to organize authorized SQLi verification/extraction into understandable phases. A phase may be unavailable or incomplete depending on DBMS, application behavior, permissions, and the injection point; a reported candidate is not a guarantee of successful extraction.

| Phase | Purpose | Primary component |
|---|---|---|
| Fingerprint / DBMS hint | Determine or use a supplied DBMS hint | `lib/beustq.py`, CLI DBMS options |
| Databases / schemas | Attempt supported metadata discovery | BEUSTQ |
| Tables | Enumerate table names where supported | BEUSTQ / `lib/tophat_dump.py` |
| Columns | Enumerate column metadata where supported | BEUSTQ / `lib/tophat_dump.py` |
| Rows / extraction | Retrieve bounded row data and record artifacts | BEUSTQ + `lib/extract.py` (TophatExtract) |
| Summary | Merge phase results and notes | `lib/tophat_dump.py` |

## 🧰 Modes and techniques

| Mode / feature | What it does | When to use |
|---|---|---|
| Category runner | Runs payloads from one named category against the selected request parameter | Narrow, controlled checks |
| `--tui` | Opens an interactive category picker/terminal interface | Exploring available categories interactively |
| `--json-login` | Sends JSON-body probes, with a selected JSON key/template | Authorized JSON API or login test fixture |
| `--shark` | Adaptive category/method workflow with candidate tracking and native dump integration | Controlled research runs with an explicit scope and output directory |
| `--exfil-full` | Enables the full native dump pipeline and related phases | Only when comprehensive extraction is explicitly authorized and necessary |
| `--production` | Applies audit/evidence behavior and conservative request defaults, plus full native extraction | A preset, **not** a safety boundary or authorization mechanism |
| `--interactive` / `--auto-dump` | Prompt before saving/extracting further, or save automatically | Use interactive mode for human review; auto mode only in a tightly controlled test |
| `--dry-run` | Loads and counts category payloads without sending them | Validate setup and category selection |
| `--replay` | Accepts a replay input path (see full CLI help for current behavior) | Reproducing a previously captured run where appropriate |

Technique details are maintained in [`tophat/Techniques.md`](tophat/Techniques.md):

| Letter | Technique | Notes |
|---|---|---|
| B | Boolean blind | Length delta and bisection-based oracle logic |
| E | Error-based | Error/syntax response signals |
| U | UNION | Marker-based UNION paths |
| S | Stacked | Existing runners and payload/tamper support; backend dependent |
| T | Time blind | RTT oracle component; documented as a future hook in the technique note |
| Q | Inline nested SELECT | Used in supported UNION/error paths |

These are implementation/research labels, not a promise that every DBMS, payload, or technique is supported in every run.

## 📋 Command cheat sheet

Run commands from `Tophat/tophat/`. The snippets below use the included localhost-only lab address so examples are safe to reproduce after starting the lab. Replace it only with an endpoint you own or are explicitly authorized to test.

### Discovery and setup

```bash
# Full CLI option reference
python3 tophat.py -help

# Short argparse help
python3 tophat.py -h

# List locally available categories and counts
python3 tophat.py --list-categories --no-banner

# Verify existing payload files and SQLite index
python3 sync_payloads.py --verify-only

# Sync from the recognized sibling source folders; --fresh removes/rebuilds payload_db
python3 sync_payloads.py --fresh
```

### Bounded category probe 

```bash
python3 tophat.py \
  -u 'http://YOURTARGET.com/sql?id=1' \
  --category sqli_hint \
  --param id \
  --max 5 \
  --stop-on-hit \
  --rps 1 \
  --timeout 10 \
  -v
```

### JSON request shape 

```bash
python3 tophat.py \
  -u 'http://YOURTARGET.com/login' \
  --json-login \
  --json-key username \
  --category json_injection_lite \
  --max 5 \
  -v
```

### Inspect-only / evidence output

```bash
python3 tophat.py \
  -u 'http://YOURTARGET.com/sql?id=1' \
  --category sqli_hint \
  --param id \
  --max 5 \
  --inspect \
  --dump-dir ./tophat_evidence \
  --json \
  -o ./tophat_evidence/results.json \
  -v
```

### Local lab extraction example

The following is intentionally scoped to the project's local lab. Extraction can access data, so do not run it against any other system unless you have explicit authorization for that exact activity.

```bash
python3 tophat.py \
  -u 'http://127.0.0.1:48777/sql?id=1' \
  --exfil-full \
  --param id \
  --dbms sqlite \
  --dump-limit 10 \
  --dump-dir ./tophat_lab_evidence \
  -v
```

### Proxy, headers, cookies, and POST data

```bash
# Route requests through a local intercepting proxy
python3 tophat.py -u 'http://YOURTARGET.com/sql?id=1' \
  --category sqli_hint --param id --max 5 \
  --proxy http://127.0.0.1:8080 -v

# Add repeatable request headers or a cookie (keep credentials out of shell history)
python3 tophat.py -u 'http://YOURTARGET.com/login' \
  --category json_injection_lite --method POST \
  --header 'Accept: application/json' \
  --cookie 'session=<test-session>' -v

# Form-encoded POST body; --param selects the field under test
python3 tophat.py -u 'http://YOURTARGET.com/search' \
  --category sqli_hint --method POST --data 'q=test&sort=recent' \
  --param q --max 5 -v
```

### Common flag groups

| Goal | Options to look at |
|---|---|
| Select target and injection point | `-u`, `--param`, `--method`, `--data`, `--json-login`, `--json-key`, `--json-template` |
| Bound request volume | `--category`, `--max`, `--stop-on-hit`, `--rps`, `--delay`, `--timeout`, `--workers`, `--kill-after` |
| Inspect traffic | `--proxy`, `--header`, `--cookie`, `--user-agent`, `--secure` |
| Review results | `--inspect`, `--evidence-dir`, `--dump-dir`, `-o`, `--json`, `-v` |
| Extraction / DBMS hint | `--tables`, `--columns`, `--dump`, `--dbms` / `--sqlmap-dbms`, `--dump-limit`, `--no-beustq`, `--no-extract` |
| Interactive / adaptive workflows | `--tui`, `--shark`, `--interactive`, `--auto-dump` |
| Request behavior / troubleshooting | `--dry-run`, `--replay`, `--batch`, `--secure`, `--no-banner` |

The full parser currently defines additional flags. Consult `python3 tophat.py -help` rather than relying on a copied flag list from an older README.

## ⚙️ Configuration reference

| Option | Current default / behavior | Notes |
|---|---|---|
| `-u`, `--url` | Empty (required for a probe) | The URL to test; ensure it belongs to your authorized scope. |
| `--category` | Empty | Required for the standard category runner unless using `--tui` or a different mode. |
| `--param` | `q` | Parameter/field selected for standard request modes. |
| `--method` | `GET` | `GET` or `POST`. |
| `--data` | Empty | `key=value&...` form data for POST usage. |
| `--rps` | `2.0` | Request pacing for the category runner. Use conservative values. |
| `--max` | `0` (no category count cap) | Set a small positive bound during initial validation. Shark uses its own fallback cap. |
| `--timeout` | `25` seconds | Per-request timeout. |
| `--proxy` | Empty | Optional proxy URL, for example a local intercepting proxy. |
| `--header` | Repeatable | Add a header using `Name: value`. |
| `--cookie` | Empty | Cookie header value; avoid putting real secrets into shell history or logs. |
| `--json-key` | `username` | JSON field selected in JSON login mode. |
| `--json-template` | Empty | Optional JSON template string for the JSON request. |
| `--dbms`, `--sqlmap-dbms` | Empty hint | Optional DBMS hint for the native engine. |
| `--dump-limit` | `50` | Row limit for native dump behavior; extraction also applies internal caps. |
| `--dump-dir` | Derived from evidence dir, otherwise mode-specific default | Destination for plaintext and evidence artifacts. |
| `--secure` | Off unless supplied | Enables certificate verification. Use it for normal HTTPS testing; do not disable TLS checks to work around an untrusted target. |
| `--no-extract` | Off | Skip TophatExtract. |
| `--no-beustq` | Off | Skip the native BEUSTQ engine. |

`--production` and `--exfil-full` apply workflow presets; neither grants authorization, limits the tool to safe behavior, nor guarantees that a target is protected from impact. Choose options deliberately and inspect the complete help output before a run.

## 📁 Evidence and outputs

Depending on mode and options, output is written beneath `--dump-dir` or `--evidence-dir` (the CLI resolves the evidence root). Possible artifacts include:

| Artifact | Description |
|---|---|
| `PAYLOAD_SYNC.json` | Detailed payload synchronization and verification report. |
| `PAYLOAD_SYNC.txt` | Compact synchronization summary including counts and verification status. |
| `TOPHAT_MERGED_PLAINTEXT.txt` | Merged native dump phase output/notes, when the dump model runs. |
| `TOPHAT_DUMP_SUMMARY.txt` | Short phase-by-phase status summary. |
| `TOPHAT_dump_manifest.txt` | Manifest of dump phases and overall status. |
| `BEUSTQ_*.txt`, `TOPHAT_*.txt` | Technique/evidence artifacts, depending on run path. |
| `extract/` | TophatExtract output, when generated by that code path. |
| JSON output file | Structured hits/session results when `-o` is used; `--json` prints structured output. |
| Audit events | Run configuration and event records for modes that enable audit logging. |

Treat output as sensitive: it can contain target URLs, request/response fragments, test inputs, discovered schema/data, and credentials or tokens inadvertently included in requests. Review and sanitize before sharing, and do not commit real target evidence to the repository.

## 🗃️ Payload corpus

`sync_payloads.py` looks for payload source data in sibling paths relative to `tophat/`, including `0DPayloads/`, `A1/0DPayloads/`, and `0DP-years23-26/`. It copies recognized source files into `tophat/payload_db/`, rebuilds `tophat/data/tophat.sqlite`, and writes a verification report. The source corpus is copied, not moved.

```bash
# From Tophat/tophat/
python3 sync_payloads.py --verify-only
python3 sync_payloads.py
python3 sync_payloads.py --fresh
```

- Use `--fresh` when you intentionally want to remove and rebuild `payload_db/` from source data.
- `--verify-only` exits non-zero if expected categories/counts do not match or payload files are missing.
- If no recognized source directories are present, syncing cannot reconstruct the full corpus. Check the source paths and read `PAYLOAD_SYNC.json` before running probes.
- `--list-categories` shows what is available to the current checkout; never assume a category from another revision exists.

## 🧪 Local lab and validation

The project includes `tests/lab_sqli_server.py`, a deliberately vulnerable SQLite-backed service that binds to `127.0.0.1:48777`. It is intended for local validation only.

Terminal 1 — from `Tophat/tophat/`:

```bash
python3 tests/lab_sqli_server.py
```

Terminal 2 — use the localhost-only URL:

```bash
cd Tophat/tophat
python3 tophat.py --list-categories --no-banner
python3 tophat.py -u 'http://127.0.0.1:48777/sql?id=1' \
  --category sqli_hint --param id --max 5 --stop-on-hit -v
```

The checked-in smoke helper exercises several CLI paths against that local lab. Run it only when the server is available and review the script before execution:

```bash
# Terminal 1: python3 tests/lab_sqli_server.py
# Terminal 2, from Tophat/tophat/:
bash tests/smoke_flags.sh
```

`requirements-dev.txt` includes pytest, but the currently visible validation helper is the smoke script; do not assume there is a complete pytest suite. Never expose the lab server to a network interface or forward its port publicly.

## 🗂️ Project layout

```text
Tophat/
├── README.md                         # Project landing page
├── LICENSE                           # MIT license
└── tophat/
    ├── tophat.py                     # CLI entry point
    ├── sync_payloads.py              # Corpus sync and integrity verification
    ├── Techniques.md                 # BEUSTQ technique notes
    ├── requirements.txt              # Runtime dependencies (httpx, rich)
    ├── requirements-dev.txt          # Development dependencies (+ pytest)
    ├── lib/
    │   ├── cli.py                    # CLI parser and mode dispatch
    │   ├── runner.py                 # Category request runner
    │   ├── shark.py                  # Adaptive workflow
    │   ├── beustq.py                 # BEUSTQ engine
    │   ├── extract.py                # TophatExtract
    │   ├── tophat_dump.py            # Native dump-phase orchestration
    │   ├── exfil_pipeline.py         # Full extraction pipeline coordination
    │   ├── json_probe.py             # JSON request probes
    │   ├── silent_inspect.py         # Response inspection helpers
    │   ├── tamper.py                 # Payload variant helpers
    │   ├── evidence.py               # Evidence persistence
    │   ├── audit.py                  # Audit event recording
    │   ├── db.py                     # Payload category/database access
    │   ├── oracle.py                 # Oracle helpers
    │   └── tui.py / dashboard.py     # Terminal interfaces
    ├── tests/
    │   ├── lab_sqli_server.py        # Local-only intentional test service
    │   └── smoke_flags.sh            # CLI smoke helper
    ├── payload_db/                   # Synchronized payload categories
    └── data/tophat.sqlite            # Local payload index
```

### Core execution sequence

```mermaid
sequenceDiagram
    actor User as Operator
    participant CLI as Tophat CLI
    participant Corpus as Payload DB / SQLite
    participant Runner as HTTP runner
    participant Target as Authorized test service
    participant Evidence as Evidence store

    User->>CLI: Select mode, URL, category, limits
    CLI->>Corpus: Load requested payload set
    Corpus-->>CLI: Payload rows
    CLI->>Runner: Configure method, parameter, pacing, headers
    loop Bounded test inputs
        Runner->>Target: Send probe request
        Target-->>Runner: HTTP response
        Runner->>Runner: Evaluate response and confidence
        opt Candidate/evidence recording enabled
            Runner->>Evidence: Record hit and run metadata
        end
    end
    opt Extraction explicitly enabled and authorized
        CLI->>Target: Run configured native phases
        Target-->>CLI: Phase responses
        CLI->>Evidence: Save bounded output and summaries
    end
    CLI-->>User: Report status and artifact location
```

## 🛠️ Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| `no payloads ... run --sync-payloads` | Category is empty or corpus not built | Run `--list-categories`; check source folders; run sync and inspect `PAYLOAD_SYNC.json`. |
| `No database — run sync first` | SQLite index does not exist | Run `python3 sync_payloads.py` from `tophat/` with source data present. |
| Verification reports mismatches | Source JSON and SQLite/files differ | Run `--verify-only` to see per-category counts; rebuild with `--fresh` only if you intend to replace generated payload files. |
| `Set --category or --tui` | Standard runner has no category | Supply a listed category or use `--tui`; mode-specific options such as JSON login and Shark have separate dispatch paths. |
| Connection refused / timeout | Lab or target is unavailable, or timeout too short | Confirm the service and URL; use the local lab for reproductions; increase timeout only when appropriate. |
| No candidate found | Category mismatch, request parameter mismatch, unsupported behavior, or no vulnerability | Confirm the request shape and selected parameter; start with dry-run; test against the included local lab. A negative result is not proof of security. |
| TLS/certificate error | Server certificate validation failed | Use a correctly trusted test certificate. `--secure` enables validation; avoid weakening TLS checks outside isolated test environments. |
| Unexpected evidence contents | Output directory reused or sensitive request data recorded | Use a fresh restricted directory, review artifacts, and remove sensitive data securely when no longer needed. |

## 🔐 Authorization and safe use

Tophat is a dual-use security-testing tool. Its probing and extraction features can affect services and expose data. By using it, you are responsible for ensuring that:

1. You own the target or have explicit, current authorization covering the exact host, endpoint, methods, and testing window.
2. The test plan permits the selected probe volume and any database/schema/row extraction. Prefer a local lab or staging environment with synthetic data.
3. You set bounded `--max`, conservative pacing, and appropriate timeouts; begin with `--dry-run` and narrow categories.
4. You avoid denial-of-service, destructive changes, persistence, or access to data outside the approved scope.
5. You protect evidence, credentials, cookies, and extracted data; share only sanitized artifacts with approved recipients.
6. You stop immediately if the service degrades, the scope is unclear, or unexpected sensitive data appears.

`--production`, `--exfil-full`, `--shark`, and `--auto-dump` are workflow options, **not** permission checks or guarantees of safe operation. Do not use the examples in this README against public or third-party systems without explicit authorization.

## 🤝 Contributing

Contributions that improve correctness, documentation, maintainability, test coverage, or safe local-lab workflows are welcome.

1. Fork the repository and create a focused branch.
2. Use a virtual environment and install `requirements-dev.txt`.
3. Keep tests scoped to the included local lab or other controlled fixtures.
4. Do not add real credentials, production URLs, target evidence, or unsanitized data to commits.
5. Update documentation when flags, defaults, outputs, or module responsibilities change.
6. Open a pull request describing the change, validation performed, and any security/privacy implications.

## 📄 License and attribution

Tophat is distributed under the [MIT License](LICENSE). Copyright © 2026 [dntaskmehow](https://github.com/dntaskmehow).

The project credits and canonical tree attribution in [`tophat/README.md`](tophat/README.md) refer to the upstream payload/tooling context. See that file and the individual source notices for attribution details.

# 👩‍💻⬆️ Version 2.2 Coming Soon! 

> Version 2.2 already and will include 👇

## 1. New Extraction mechanics on the following:

### A. Updated In-band's (UNION)

When reflections appear on the page, BEUSTQ appends `UNION SELECT` with marker-wrapped inner SQL:

```sql
SELECT CONCAT('qpxzq', (SELECT schema_name FROM information_schema.schemata LIMIT 12), 'qzvzq')
```

Regex: `qpxzq(.*?)qzvzq` → parsed tokens.

### B. Updated Inference's (boolean blind)

When the app does not reflect rows, BEUSTQ asks true/false questions (response length delta) and **ASCII bisection** per character (`SUBSTRING` + `ASCII`).

### C. Updated Error channel's

`EXTRACTVALUE` / syntax errors → DBMS fingerprint and version leaks (`lib/beustq.py`).

### D. Updated Time blind (bounded)

`IF(cond,SLEEP(n),0)` gates exist for confirmation (`T13`/`T14`); kept **fast** by default — not the primary path.

### E. NEW Wordlist-assisted blind

`data/wordlists/the_dntask_wordlist.txt` feeds **table EXISTS** checks when UNION catalog fails (`T11`). Alias: `--wordlist dntask` / `load_dntask_schema_lines()`.

### F. NEW Optional local LLM

`--llm-guess` → `lib/llm_guess.py` (subprocess, ~2.5s cap). Env: `TOPHAT_LLM_CMD`, `TOPHAT_LLM_BIN`, `VULNLLM_PATH`, or `vulnllm` on `PATH`. **Off unless you opt in.**

---

## 2. Twenty NEW custom enumeration techniques

Run `python3 tophat.py --list-techniques`. Registry: `lib/enum_techniques.py`.

| ID | Channel | Summary |
|----|---------|---------|
| T01 | U | UNION ORDER BY column count |
| T02 | U | `information_schema.schemata` in-band |
| T03 | U | `information_schema.tables` in-band |
| T04 | U | `information_schema.columns` in-band |
| T05 | U | GROUP_CONCAT / marker row bundles |
| T06 | U | LIMIT offset row streaming |
| T07 | E | EXTRACTVALUE fingerprint |
| T08 | E | UPDATEXML error channel (MySQL) |
| T09 | B | Boolean length delta |
| T10 | B | ASCII bisection blind strings |
| T11 | W | Wordlist table EXISTS |
| T12 | B | Blind `SELECT database()` |
| T13 | T | SLEEP time gate |
| T14 | T | Conditional IF+SLEEP |
| T15 | U | Marker delimiter sandwich |
| T16 | U | Column separator `:~:` |
| T17 | U | Tamper chain rotation (`lib/tamper.py`) |
| T18 | U | SQLite `sqlite_master` |
| T19 | L | Local LLM name proposals |
| T20 | E | HTTP banner (`Server`, `X-Powered-By`, OS hint) |

---

## 3. NEW Delimiter sandwich and terminal rendering

**Markers** (`lib/beustq.py`):

- Left / right: `qpxzq` … `qzvzq`
- Column middle: `:~:`

**Dump row SQL (concept):**

```sql
SELECT CONCAT('qpxzq', CONCAT_WS(':~:', col1, col2), 'qzvzq')
FROM `db`.`table` LIMIT 0,1;
```

**Pipeline:**

```
HTTP response → regex marker extract → split columns → dict of columns
    → lib/dump_render.db_table_values() → ASCII grid + evidence files
    → lib/dump_cache.save_artifact() → ~/.local/share/tophat/output/<host>/session.sqlite
```

**TUI note:** `lib/tui.py` can decouple parse workers from display (tree for dbs/tables/columns is the intended evolution); CLI prints streaming ASCII today.

⭐ If you want v2.2! It's dropping sooner than you think!

