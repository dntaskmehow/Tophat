from __future__ import annotations

import asyncio
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.panel import Panel

from .banner import print_banner
from .dashboard import ATTRIBUTION, build_live, header_panel
from .db import count_category, list_categories
from .evidence import EvidenceStore, HitRecord
from .beustq import run_beustq_pipeline
from .extract import tophat_extract
from .interactive import prompt_dump_action
from .runner import FireResult, Runner
from .tophat_dump import run_tophat_dump_model

console = Console()


def pick_category() -> str:
    print_banner(console)
    console.print(Panel(f"select category · {ATTRIBUTION}", border_style="dim"))
    cats = list_categories()
    for i, c in enumerate(cats, 1):
        console.print(f" [cyan]{i:2}[/cyan] {c}")
    while True:
        raw = console.input("[bold]category #> [/bold]").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(cats):
            return cats[int(raw) - 1]
        if raw in cats:
            return raw
        console.print("[red]invalid[/red]")


def run_tui(
    url: str,
    runner: Runner,
    rows: list,
    category: str,
    stop_on_hit: bool,
    *,
    evidence_dir: Path | None = None,
    extract: bool = True,
    sqlmap_dbms: str = "",
    interactive: bool = True,
    auto_dump: bool = False,
) -> list[FireResult]:
    store = EvidenceStore(evidence_dir or Path("tophat_evidence"), tool="Tophat")
    store.set_target(url)

    results: list[FireResult] = []
    hit_rows: list[tuple[str, str, str, str]] = []
    hits = 0
    phase = "probe"
    do_extract = extract
    cats = list_categories()
    cat_counts = {c: count_category(c) for c in cats}
    last_ms, last_status, last_pid = 0.0, 0, ""

    def on_progress(res: FireResult, n: int, total: int) -> None:
        results.append(res)
        if res.verdict.fired or res.verdict.confidence >= 0.72:
            nonlocal hits, phase
            hits += 1
            hit_rows.append(
                (res.pid, str(res.status), f"{res.verdict.confidence:.2f}", res.verdict.evidence)
            )
            store.record_hit(
                HitRecord(
                    pid=res.pid,
                    title=res.title,
                    category=category,
                    url=url,
                    status=res.status,
                    elapsed_ms=res.elapsed_ms,
                    confidence=res.verdict.confidence,
                    evidence=res.verdict.evidence,
                    payload=res.payload,
                    body_excerpt=res.body_preview,
                    request_url=res.url,
                )
            )

    async def _main():
        nonlocal phase, do_extract
        total_n = len(rows)
        with Live(
            build_live(
                tool="Tophat",
                target=url,
                category=category,
                progress=f"0/{total_n}",
                hits=0,
                fired=0,
                phase=phase,
                hit_rows=[],
                dumpable=runner.silent.likely_dumpable,
                silent=len(runner.silent.findings),
                total=total_n,
                done=0,
                rps=runner.rps,
                all_categories=cats,
                cat_counts=cat_counts,
            ),
            console=console,
            refresh_per_second=8,
        ) as live:
            total = len(rows)

            def _tick(res: FireResult, n: int, t: int) -> None:
                nonlocal last_ms, last_status, last_pid
                on_progress(res, n, t)
                last_ms, last_status, last_pid = res.elapsed_ms, res.status, res.pid
                live.update(
                    build_live(
                        tool="Tophat",
                        target=url,
                        category=category,
                        progress=f"{n}/{t}",
                        hits=hits,
                        fired=sum(1 for r in results if r.verdict.fired),
                        phase=phase,
                        hit_rows=hit_rows,
                        dumpable=runner.silent.likely_dumpable,
                        silent=len(runner.silent.findings),
                        total=t,
                        done=n,
                        rps=runner.rps,
                        last_ms=last_ms,
                        last_status=last_status,
                        last_pid=last_pid,
                        all_categories=cats,
                        cat_counts=cat_counts,
                    )
                )

            await runner.run_category(category, rows, stop_on_hit=stop_on_hit, on_progress=_tick)

            if do_extract and (hits or runner.silent.likely_dumpable) and "sqli" in category:
                phase = "BEUSTQ"
                live.update(
                    build_live(
                        tool="Tophat",
                        target=url,
                        category=category,
                        progress="beustq",
                        hits=hits,
                        fired=hits,
                        phase=phase,
                        hit_rows=hit_rows,
                        dumpable=True,
                        silent=len(runner.silent.findings),
                    )
                )
                beustq = run_beustq_pipeline(
                    url,
                    param=runner.param,
                    method=runner.method,
                    data=runner.data,
                    headers=runner.headers,
                    dbms_hint=sqlmap_dbms,
                    store=store,
                )
                if beustq.dumpable or runner.silent.likely_dumpable:
                    action = prompt_dump_action(console, beustq, store, auto=auto_dump)
                    if action == "continue" and not beustq.dumpable:
                        do_extract = False
                phase = "TophatExtract"
                live.update(
                    build_live(
                        tool="Tophat",
                        target=url,
                        category=category,
                        progress="extract",
                        hits=hits,
                        fired=hits,
                        phase=phase,
                        hit_rows=hit_rows,
                    )
                )
                if do_extract:
                    tophat_extract(
                        url,
                        param=runner.param,
                        method=runner.method,
                        data=runner.data,
                        headers=runner.headers,
                        dbms=sqlmap_dbms,
                        store=store,
                    )
                phase = "Tophat-dump"
                run_tophat_dump_model(
                    url,
                    param=runner.param,
                    dbms_hint=sqlmap_dbms,
                    method=runner.method,
                    data=runner.data,
                    headers=runner.headers,
                    store=store,
                    dump_dir=store.root,
                    do_tables=True,
                    do_columns=True,
                    do_dump=True,
                )
                phase = "done"

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        runner.cancel()
    console.print(Panel(f"evidence → {store.root}\n{ATTRIBUTION}", title="inspect complete", border_style="green"))
    return results