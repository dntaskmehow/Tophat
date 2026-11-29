from __future__ import annotations

import json
from pathlib import Path

from rich.align import Align
from rich.box import HEAVY
from rich.color import Color
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.style import Style
from rich.table import Table
from rich.text import Text

ATTRIBUTION = "@dntaskmehow"
VERSION = "2.1-native"
PROJECT_URL = "https://github.com/dntaskmehow/Tophat"

# Tophat Banner (raw string prevents Python 3.12+ SyntaxWarning on backslashes)
TOPHAT_ART = r"""
 _________  ________  ________  ___  ___  ________  _________       
|\___   ___\\   __  \|\   __  \|\  \|\  \|\   __  \|\___   ___\     
\|___ \  \_\ \  \|\  \ \  \|\  \ \  \\\  \ \  \|\  \|___ \  \_|     
     \ \  \ \ \  \\\  \ \   ____\ \   __  \ \   __  \   \ \  \      
      \ \  \ \ \  \\\  \ \  \___|\ \  \ \  \ \  \ \  \   \ \  \     
       \ \__\ \ \_______\ \__\    \ \__\ \__\ \__\ \__\   \ \__\    
        \|__|  \|_______|\|__|     \|__|\|__|\|__|\|__|    \|__|V.2.1  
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

            categories = list_categories()
            cats = len(categories)
            total = sum(count_category(c) for c in categories)
            ok = "yes" if total else "no"
        except Exception:
            pass
    return total, cats, ok


def _gradient_text(
    ascii_art: str,
    start_rgb: tuple[int, int, int],
    end_rgb: tuple[int, int, int],
) -> Text:
    """Applies a smooth horizontal RGB gradient across multi-line ASCII art."""
    lines = ascii_art.strip("\n").splitlines()
    max_len = max((len(line) for line in lines), default=1)
    result = Text()

    for line in lines:
        for i, char in enumerate(line):
            if char.isspace():
                result.append(char)
                continue
            ratio = i / max(max_len - 1, 1)
            r = int(start_rgb[0] + (end_rgb[0] - start_rgb[0]) * ratio)
            g = int(start_rgb[1] + (end_rgb[1] - start_rgb[1]) * ratio)
            b = int(start_rgb[2] + (end_rgb[2] - start_rgb[2]) * ratio)
            result.append(char, style=Style(color=Color.from_rgb(r, g, b), bold=True))
        result.append("\n")

    return result


def print_banner(console: Console | None = None, *, tip: str = "", compact: bool = False) -> None:
    c = console or Console()
    total, cats, verify = _corpus_stats()

    # 1. Gradient ASCII Logo (Crimson -> Electric Amber)
    logo = _gradient_text(TOPHAT_ART, start_rgb=(255, 45, 85), end_rgb=(255, 180, 0))

    # 2. Tagline & Version Header
    tagline = Text.assemble(
        (" 🎩 TOPHAT ", "bold white on red"),
        (f" v{VERSION} ", "bold black on yellow"),
        ("  ·  ", "dim"),
        (f"{ATTRIBUTION}", "bold cyan"),
        (" — ", "dim"),
        ("inspect · extract · dump", "bold italic bright_white"),
    )

    # 3. Structured Telemetry Grid
    stats_grid = Table.grid(padding=(0, 2))
    stats_grid.add_column(style="bold bright_red", justify="right")
    stats_grid.add_column(style="white")

    verify_badge = (
        Text(" VERIFIED ", style="bold black on green")
        if str(verify).lower() in ("true", "ok", "1", "yes")
        else Text(f" {verify.upper()} ", style="bold black on yellow")
    )

    stats_grid.add_row(
        "CORPUS",
        Text.assemble(
            (f"{total:,}", "bold bright_yellow"),
            (" payloads across ", "dim"),
            (f"{cats}", "bold bright_cyan"),
            (" categories", "dim"),
            ("  │  ", "dim"),
            ("Sync: ", "dim"),
            verify_badge,
        ),
    )
    stats_grid.add_row(
        "VECTORS",
        Text("BEUSTQ · Native Dump · Shark Engine", style="bright_white"),
    )
    stats_grid.add_row(
        "MODES",
        Text("probe · json-login · tui · exfil-full · production", style="dim white"),
    )
    stats_grid.add_row(
        "SOURCE",
        Text(PROJECT_URL, style=f"underline bright_cyan link {PROJECT_URL}"),
    )

    # 4. Assemble Sections
    elements = []
    if not compact:
        elements.append(Align.center(logo))

    elements.extend([
        Align.center(tagline),
        Rule(style="red"),
        Align.center(stats_grid),
    ])

    if tip:
        elements.append(Rule(style="dim red"))
        elements.append(
            Align.center(
                Text.assemble(
                    (" 💡 TIP ", "bold black on bright_cyan"),
                    (f" {tip}", "italic bright_white"),
                )
            )
        )

    # 5. Render Outer Frame
    c.print(
        Panel(
            Group(*elements),
            box=HEAVY,
            border_style="bright_red",
            subtitle="[dim]standalone payload orchestrator & sqli framework[/dim]",
            subtitle_align="right",
            padding=(1, 2),
            expand=False,
        )
    )
