from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich.console import Console

from .banner import print_banner

_TOP = Path(__file__).resolve().parent.parent
if str(_TOP) not in sys.path:
    sys.path.insert(0, str(_TOP))

from sync_payloads import sync as sync_payloads
from .db import count_category, list_categories, load_category
from .runner import Runner
from .tui import pick_category, run_tui

console = Console()

BIG_HELP = """
╔════════════════════════════════════════════════════╗
║  Tophat · @dntaskmehow — inspect · extract · dump  ║
╚════════════════════════════════════════════════════╝
          Payloads live in payload_db

USAGE:
  tophat.py -u URL --category lfi_traversal
  tophat.py -u URL --json-login --json-key username
  tophat.py -u URL --tui
  tophat.py --sync-payloads

JSON login API:
  --json-login  POST application/json (username/password template)
  --json-key    Field to inject (default username)
  --json-template  Inline JSON template string
  --tables / --columns / --dump  Native dump phases (BEUSTQ + TophatExtract) after SQLi hit

FLAGS (highlights):
  -u / --url Target URL
  -p / --proxy MITM proxy http://127.0.0.1:8080
  --category Attack type (or pick in --tui)
  --param Injection param name (default q)
  --method GET or POST
  --tables / --columns / --dump  Native dump model after JSON SQLi hit
  --shark  Pivot categories/methods; native dump; plaintext in --dump-dir
  --dump-dir  Plaintext evidence (default ./tophat_shark_dump)
  --production  Audit + conservative limits + full exfil preset (no target gates)
  --exfil-full  BEUSTQ + extract native dump (dbs/tables/columns/rows) in one pass
  -help This screen
"""


def _parse_data(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in raw.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _headers(args) -> dict[str, str]:
    h = {"X-Researcher": "@dntaskmehow", "User-Agent": "Tophat/2.0 (@dntaskmehow)"}
    if args.cookie:
        h["Cookie"] = args.cookie
    if args.user_agent:
        h["User-Agent"] = args.user_agent
    for item in args.header or []:
        if ":" in item:
            k, v = item.split(":", 1)
            h[k.strip()] = v.strip()
    return h


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="Tophat", add_help=False)
    p.add_argument("-h", action="store_true", help="short help")
    p.add_argument("-help", action="store_true", help="full help")
    p.add_argument("-u", "--url", default="")
    p.add_argument("-p", "--proxy", default="")
    p.add_argument("--category", default="")
    p.add_argument("--param", default="q")
    p.add_argument("--method", default="GET", choices=("GET", "POST"))
    p.add_argument("--data", default="")
    p.add_argument("--rps", type=float, default=2.0)
    p.add_argument("--max", type=int, default=0)
    p.add_argument("--stop-on-hit", action="store_true")
    p.add_argument("--header", action="append", default=[])
    p.add_argument("--cookie", default="")
    p.add_argument("--user-agent", default="")
    p.add_argument("--insecure", action="store_true", default=True)
    p.add_argument("--secure", action="store_true")
    p.add_argument("--timeout", type=float, default=25.0)
    p.add_argument("-o", "--output", default="")
    p.add_argument("--json", action="store_true")
    p.add_argument("--tui", action="store_true")
    p.add_argument("--sync-payloads", action="store_true")
    p.add_argument("--list-categories", action="store_true")
    p.add_argument("--delay", type=float, default=0.0)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--oob-server", default="")
    p.add_argument("--ja3-profile", default="chrome")
    p.add_argument("--evidence-dir", default="")
    p.add_argument("--batch", action="store_true")
    p.add_argument("--replay", default="")
    p.add_argument("--kill-after", type=int, default=0)
    p.add_argument("--json-login", action="store_true", help="JSON body probe mode")
    p.add_argument("--json-key", default="username", help="JSON field for injection")
    p.add_argument("--json-template", default="", help='Template JSON e.g. {"username":"x","password":"y"}')
    p.add_argument("--tables", action="store_true", help="Enumerate tables (native dump model)")
    p.add_argument("--columns", action="store_true", help="Enumerate columns (native dump model)")
    p.add_argument("--dump", action="store_true", help="Row dump via TophatExtract (native)")
    p.add_argument("--sqlmap-dbms", default="", help="DBMS hint for BEUSTQ/extract (mysql, sqlite, …)")
    p.add_argument("--dbms", default="", help="Alias for --sqlmap-dbms")
    p.add_argument("--shark", action="store_true", help="Adaptive bite + native dump on strong SQLi")
    p.add_argument("--dump-dir", default="", help="Plaintext dump directory")
    p.add_argument("--inspect", action="store_true", help="Store hits/evidence (default with --tui/--shark)")
    p.add_argument("--no-extract", action="store_true", help="Skip TophatExtract native SQL pass")
    p.add_argument("--no-beustq", action="store_true", help="Disable native BEUSTQ engine")
    p.add_argument("--auto-dump", action="store_true", help="Auto-save on dumpable (no prompt)")
    p.add_argument("--interactive", action="store_true", help="Prompt dump/extract/save/continue when dumpable")
    p.add_argument("--production", action="store_true", help="Preset: audit, limits, exfil-full (operator confirms authorization)")
    p.add_argument("--exfil-full", action="store_true", help="Run full native exfil dump model")
    p.add_argument("--dump-limit", type=int, default=50, help="Max rows per table in native dump")
    p.add_argument("--no-banner", action="store_true", help="Skip msf-style startup banner")
    return p


def _maybe_banner(args, tip: str = "") -> None:
    if not args.no_banner:
        print_banner(console, tip=tip)


def _evidence_dir(args) -> Path:
    return Path(args.dump_dir or args.evidence_dir or "tophat_evidence")


def _apply_production_preset(args) -> None:
    if not (args.production or args.exfil_full):
        return
    args.inspect = True
    args.tables = True
    args.columns = True
    args.dump = True
    args.auto_dump = True
    args.exfil_full = args.exfil_full or args.production
    if args.max == 0:
        args.max = 25
    args.rps = min(args.rps, 2.0)
    args.timeout = min(args.timeout, 45.0)


def _audit_for(args) -> "AuditLog":
    from .audit import AuditLog

    root = _evidence_dir(args) if (args.production or args.inspect or args.exfil_full) else None
    log = AuditLog(root)
    if root:
        log.emit(
            "run_config",
            url=args.url,
            production=args.production,
            exfil_full=args.exfil_full,
            max=args.max,
            rps=args.rps,
            category=args.category or "",
        )
    return log


def _dbms_hint(args) -> str:
    return args.sqlmap_dbms or args.dbms or ""


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _apply_production_preset(args)
    if args.help:
        console.print(BIG_HELP)
        return 0
    if args.h:
        build_parser().print_help()
        return 0
    if args.sync_payloads:
        _maybe_banner(args, tip="Run --verify-only after sync to confirm corpus integrity.")
        n = sync_payloads()
        console.print(f"[green]synced {n} payloads[/green] → payload_db + data/tophat.sqlite · @dntaskmehow")
        return 0
    if args.list_categories:
        _maybe_banner(args)
        for c in list_categories():
            console.print(f"{c}: {count_category(c)}")
        return 0
    if not args.url:
        print_banner(console, tip="Pass -u URL to probe, or -help for full flag matrix.")
        console.print("[yellow]Tophat needs -u URL (or -help)[/yellow]")
        return 2

    _maybe_banner(args)
    audit = _audit_for(args)

    if args.exfil_full and not args.shark:
        from .evidence import EvidenceStore
        from .exfil_pipeline import run_exfil_pipeline

        store = EvidenceStore(_evidence_dir(args), tool="Tophat")
        store.set_target(args.url)
        tmpl = json.loads(args.json_template) if args.json_template else None
        report = run_exfil_pipeline(
            url=args.url,
            param=args.json_key if args.json_login else args.param,
            method="POST" if args.json_login else args.method,
            headers=_headers(args),
            store=store,
            audit=audit,
            json_login=args.json_login,
            json_key=args.json_key,
            json_template=tmpl,
            data=_parse_data(args.data),
            dbms=_dbms_hint(args),
            proxy=args.proxy or "",
            skip_beustq=args.no_beustq,
            skip_extract=args.no_extract,
            dump_limit=args.dump_limit,
        )
        ok = report.ok or report.beustq_dumpable
        console.print(
            f"exfil-full: dump_ok={report.ok} beustq={report.beustq_dumpable} → {store.root} · @dntaskmehow"
        )
        return 0 if ok else 1

    if args.shark:
        from .shark import run_shark

        dump_dir = _evidence_dir(args)
        tmpl = json.loads(args.json_template) if args.json_template else None
        report = run_shark(
            url=args.url,
            proxy=args.proxy or None,
            param=args.param if not args.json_login else args.json_key,
            method=args.method,
            data=_parse_data(args.data),
            headers=_headers(args),
            timeout=args.timeout,
            insecure=not args.secure,
            json_login=args.json_login,
            json_key=args.json_key,
            json_template=tmpl,
            sqlmap_dbms=_dbms_hint(args),
            tables=args.tables or True,
            columns=args.columns or True,
            dump=args.dump or True,
            dump_dir=dump_dir,
            max_per_cat=args.max or 30,
            verbose=args.verbose,
            console=console,
        )
        audit.emit("shark_done", bites=len(report.bites), dump_ok=report.dump_ok)
        console.print(f"shark: bites={len(report.bites)} dump_ok={report.dump_ok} → {dump_dir}")
        if args.output:
            Path(args.output).write_text(
                json.dumps(
                    {
                        "researcher": "dntaskmehow",
                        "mode": "shark",
                        "bites": [b.__dict__ for b in report.bites[:20]],
                        "plaintext": report.plaintext,
                        "discarded": report.discarded,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        return 0 if report.dump_ok or any(b.confidence >= 0.85 for b in report.bites) else 1

    if args.json_login:
        from .evidence import EvidenceStore, HitRecord
        from .extract import tophat_extract
        from .json_probe import run_json_probe
        store = EvidenceStore(_evidence_dir(args), tool="Tophat")
        store.set_target(args.url)
        category = args.category or "json_injection_lite"
        rows = load_category(category, args.max or 0)
        if not rows:
            console.print(f"no payloads for {category} — run --sync-payloads")
            return 2
        tmpl = None
        if args.json_template:
            tmpl = json.loads(args.json_template)
        results = run_json_probe(
            args.url,
            rows,
            field=args.json_key,
            method=args.method,
            headers=_headers(args),
            template=tmpl,
            timeout=args.timeout,
            insecure=not args.secure,
            proxy=args.proxy or None,
        )
        hits = [r for r in results if r.hit or r.confidence >= 0.72]
        for r in results:
            if r.hit or r.confidence >= 0.4:
                store.record_hit(
                    HitRecord(
                        pid=r.pid,
                        title=r.title,
                        category=category,
                        url=args.url,
                        status=r.status,
                        elapsed_ms=r.elapsed_ms,
                        confidence=r.confidence,
                        evidence=r.evidence,
                        payload=r.payload,
                        body_excerpt="",
                        mode="json",
                    )
                )
            if args.verbose or r.hit:
                console.print(f"{r.pid} conf={r.confidence:.2f} HIT={r.hit} {r.evidence} [{r.status}] {r.title}")
        payload = {
            "researcher": "dntaskmehow",
            "mode": "json_login",
            "url": args.url,
            "field": args.json_key,
            "hits": [r.__dict__ for r in hits],
            "all": [r.__dict__ for r in results],
        }
        if args.output:
            Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if args.json:
            console.print_json(data=payload)
        if hits and not args.no_beustq:
            from .beustq import run_beustq_pipeline
            from .interactive import prompt_dump_action

            bq = run_beustq_pipeline(
                args.url,
                param=args.json_key,
                method="POST",
                headers=_headers(args),
                json_template=tmpl or {"username": "admin", "password": "test"},
                dbms_hint=_dbms_hint(args),
                proxy=args.proxy or None,
                store=store,
            )
            if bq.dumpable:
                console.print("[green]◎ BEUSTQ: dumpable data[/green] · @dntaskmehow")
            if args.interactive or args.auto_dump:
                prompt_dump_action(console, bq, store, auto=args.auto_dump)
        if hits and not args.no_extract:
            tophat_extract(
                args.url,
                param=args.json_key,
                method="POST",
                headers=_headers(args),
                json_template=tmpl or {"username": "admin", "password": "test"},
                dbms=_dbms_hint(args),
                proxy=args.proxy or None,
                store=store,
            )
        if hits and (args.tables or args.columns or args.dump):
            from .tophat_dump import run_tophat_dump_model

            dump = run_tophat_dump_model(
                args.url,
                param=args.json_key,
                dbms_hint=_dbms_hint(args),
                proxy=args.proxy or None,
                method="POST",
                headers=_headers(args),
                json_template=tmpl or {"username": "admin", "password": "test"},
                store=store,
                dump_dir=store.root,
                skip_beustq=args.no_beustq,
                skip_extract=args.no_extract,
                do_tables=args.tables or True,
                do_columns=args.columns or True,
                do_dump=args.dump or True,
                dump_limit=args.dump_limit,
            )
            console.print(f"dump: ok={dump.ok} inspect → {store.root}")
        return 0 if hits else 1

    category = args.category
    if args.tui and not category:
        category = pick_category()
    if not category:
        console.print("Set --category or --tui")
        return 2
    rows = load_category(category, args.max)
    if not rows:
        console.print(f"no payloads for {category} — run --sync-payloads")
        return 2
    if args.dry_run:
        console.print(f"dry-run {len(rows)} payloads category={category}")
        return 0
    runner = Runner(
        args.url,
        proxy=args.proxy or None,
        param=args.param,
        method=args.method,
        data=_parse_data(args.data),
        headers=_headers(args),
        timeout=args.timeout,
        insecure=not args.secure,
        rps=args.rps,
    )
    from .evidence import EvidenceStore, HitRecord
    from .extract import tophat_extract

    ev_dir = _evidence_dir(args)
    store = EvidenceStore(ev_dir, tool="Tophat") if (args.inspect or args.tui or args.tables or args.dump) else None
    if store:
        store.set_target(args.url)
    if args.tui:
        results = run_tui(
            args.url,
            runner,
            rows,
            category,
            args.stop_on_hit,
            evidence_dir=ev_dir,
            extract=not args.no_extract,
            sqlmap_dbms=_dbms_hint(args),
            interactive=args.interactive,
            auto_dump=args.auto_dump,
        )
    else:

        def _on_progress(r, n, t):
            if store and (r.verdict.fired or r.verdict.confidence >= 0.4):
                store.record_hit(
                    HitRecord(
                        pid=r.pid,
                        title=r.title,
                        category=category,
                        url=args.url,
                        status=r.status,
                        elapsed_ms=r.elapsed_ms,
                        confidence=r.verdict.confidence,
                        evidence=r.verdict.evidence,
                        payload=r.payload,
                        body_excerpt=r.body_preview,
                        request_url=r.url,
                    )
                )
            if args.verbose or r.verdict.fired:
                console.print(
                    f"{r.pid} conf={r.verdict.confidence:.2f} {r.status} "
                    f"{r.elapsed_ms:.0f}ms {'●' if r.verdict.fired else '○'} {r.verdict.evidence}"
                )

        async def _cli():
            return await runner.run_category(
                category,
                rows,
                max_n=args.max,
                stop_on_hit=args.stop_on_hit,
                on_progress=_on_progress,
            )

        results = asyncio.run(_cli())
        hit_n = sum(1 for r in results if r.verdict.fired)
        if store and hit_n:
            if "sqli" in category and not args.no_extract:
                tophat_extract(
                    args.url,
                    param=args.param,
                    method=args.method,
                    data=_parse_data(args.data),
                    headers=_headers(args),
                    dbms=_dbms_hint(args),
                    proxy=args.proxy or None,
                    store=store,
                )
            if args.tables or args.columns or args.dump:
                from .tophat_dump import run_tophat_dump_model

                run_tophat_dump_model(
                    args.url,
                    param=args.param,
                    dbms_hint=_dbms_hint(args),
                    proxy=args.proxy or None,
                    method=args.method,
                    data=_parse_data(args.data),
                    headers=_headers(args),
                    store=store,
                    dump_dir=store.root,
                    skip_beustq=args.no_beustq,
                    skip_extract=args.no_extract,
                    do_tables=args.tables or True,
                    do_columns=args.columns or True,
                    do_dump=args.dump or True,
                    dump_limit=args.dump_limit,
                )
    if args.output:
        runner.save_session(Path(args.output), category, results)
    if args.json:
        console.print_json(
            data={
                "researcher": "dntaskmehow",
                "category": category,
                "hits": [r for r in results if r.verdict.fired],
            }
        )
    hits = sum(1 for r in results if r.verdict.fired)
    if store:
        console.print(f"done: {len(results)} fired, {hits} hits · inspect → {store.root} · @dntaskmehow")
    else:
        console.print(f"done: {len(results)} fired, {hits} hits · @dntaskmehow")
    return 0 if hits else 1


if __name__ == "__main__":
    sys.exit(main())
