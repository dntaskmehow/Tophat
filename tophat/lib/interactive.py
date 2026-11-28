from __future__ import annotations

from rich.console import Console
from rich.prompt import Prompt

from .beustq import BeustqReport
from .evidence import EvidenceStore


def prompt_dump_action(
    console: Console,
    report: BeustqReport,
    store: EvidenceStore,
    *,
    auto: bool = False,
    default: str = "continue",
) -> str:
    """Ask operator what to do when data looks dumpable (TTY only unless --auto-dump)."""
    if auto:
        if report.dumpable:
            store.record_plain(
                "AUTO_EXTRACT.txt",
                f"dumpable=yes techniques={','.join(report.techniques_used)}\n",
            )
        return "save"

    if not report.dumpable:
        return "continue"

    console.print("[bold green]◎ dumpable data detected[/bold green] · @dntaskmehow")
    console.print(f"  dbms={report.dbms} dbs={report.databases} techniques={report.techniques_used}")

    choice = Prompt.ask(
        "Action",
        choices=["dump", "extract", "save", "continue"],
        default=default,
        show_choices=True,
    )
    if choice in ("dump", "extract", "save"):
        store.record_plain("USER_CHOICE.txt", f"action={choice}\n")
    return choice