from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

ATTRIBUTION = "@dntaskmehow"
VERSION = "2.1-native"
PROJECT_URL = "https://github.com/dntaskmehow/master/tophat"

# Tophat Banner
TOPHAT_ART = r"""
 _________  ________  ________  ___  ___  ________  _________       
|\___   ___\\   __  \|\   __  \|\  \|\  \|\   __  \|\___   ___\     
\|___ \  \_\ \  \|\  \ \  \|\  \ \  \\\  \ \  \|\  \|___ \  \_|     
     \ \  \ \ \  \\\  \ \   ____\ \   __  \ \   __  \   \ \  \      
      \ \  \ \ \  \\\  \ \  \___|\ \  \ \  \ \  \ \  \   \ \  \     
       \ \__\ \ \_______\ \__\    \ \__\ \__\ \__\ \__\   \ \__\    
        \|__|  \|_______|\|__|     \|__|\|__|\|__|\|__|    \|__|V2.1    
                            @dntaskmehow                                      
                                                                    
                                                                    
"""


def _corpus_stats() -> tuple[int, int, str]:
    root = Path(__file__).resolve().parent.parent
    sync = root / "PAYLOAD_SYNC.json"
    total, cats = 0, 0
    ok = "?"
    if sync.is_file():
        data = json.loads(sync.read_text(encoding="utf-8"))
        total = int(data.get("total_payloads", 0))
        cats = int(data.get("categories", 0))
        ok = "yes" if data.get("ok") else "no"
    if not total:
        try:
            from .db import count_category, list_categories

            cats = len(list_categories())
            total = sum(count_category(c) for c in list_categories())
            ok = "yes" if total else "no"
        except Exception:
            pass
    return total, cats, ok


def print_banner(console: Console | None = None, *, tip: str = "") -> None:
    c = console or Console()
    total, cats, verify = _corpus_stats()
    art = TOPHAT_ART.replace("##", "[bold red]##[/bold red]")
    logo = Text.from_markup(art, style="bold white")

    bar1 = Text.assemble(
        ("       ", ""),
        ("=[ ", "bold yellow"),
        (f"Tophat v{VERSION}", "bold yellow"),
        (" ]=", "bold yellow"),
    )
    bar2 = Text(
        f"+ -- --=[ {total:,} payloads · {cats} categories · BEUSTQ · native dump · Shark ]=",
        style="bold white",
    )
    bar3 = Text(
        f"+ -- --=[ modes: probe · json-login · tui · exfil-full · production · sync-verify={verify} ]=",
        style="dim",
    )
    bar4 = Text(PROJECT_URL, style="cyan link")
    bar5 = Text(f"{ATTRIBUTION} · standalone payload orchestrator & sqli injection framework", style="green")
    if tip:
        bar0 = Text(f"[*] Tip: {tip}", style="italic dim")
        body = Group(bar0, logo, bar1, bar2, bar3, bar4, bar5)
    else:
        body = Group(logo, bar1, bar2, bar3, bar4, bar5)
    c.print(Panel(body, border_style="red", padding=(0, 1)))


def prompt_line() -> str:
    return "[bold red]tophat[/bold red] [bold yellow]>[/bold yellow] "
