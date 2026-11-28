from __future__ import annotations

from rich.align import Align
from rich.console import Group, RenderableType
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .banner import ATTRIBUTION, VERSION

def header_panel(tool: str = "Tophat") -> Panel:
    bar = Text.assemble(
        (f"{tool}", "bold cyan"),
        ("  ·  ", "dim"),
        (ATTRIBUTION, "bold green"),
        (f"  ·  v{VERSION}  ·  inspect · extract · dump", "dim"),
    )
    return Panel(Align.center(bar), border_style="red", title="[bold]① mission[/bold]")


def _spark(n: int, total: int, width: int = 28) -> str:
    if total <= 0:
        return "·" * width
    filled = int(width * min(1.0, n / total))
    return "█" * filled + "░" * (width - filled)


def stats_panel(
    *,
    target: str,
    category: str,
    progress: str,
    hits: int,
    fired: int,
    phase: str = "probe",
    dumpable: bool = False,
    silent: int = 0,
    total: int = 0,
    done: int = 0,
    rps: float = 0.0,
) -> Panel:
    t = Table.grid(padding=(0, 1))
    t.add_column(style="dim cyan", justify="right")
    t.add_column(style="white")
    t.add_row("target", target[:52] + ("…" if len(target) > 52 else ""))
    t.add_row("category", category)
    t.add_row("phase", f"[bold yellow]{phase}[/bold yellow]")
    t.add_row("progress", progress)
    t.add_row("bar", _spark(done, total or 1))
    t.add_row("hits", f"[bold green]{hits}[/bold green]")
    t.add_row("fired", str(fired))
    t.add_row("silent-200", str(silent))
    t.add_row("dumpable", "[bold red]YES[/bold red]" if dumpable else "—")
    t.add_row("rps", f"{rps:.1f}")
    return Panel(t, title="[bold]② target[/bold]", border_style="blue")


def corpus_panel(*, categories: list[str], active: str, counts: dict[str, int] | None = None) -> Panel:
    table = Table(show_header=True, header_style="bold", expand=True, box=None, padding=(0, 1))
    table.add_column("#", width=3, style="dim")
    table.add_column("category", ratio=2)
    table.add_column("n", justify="right", width=6)
    counts = counts or {}
    for i, cat in enumerate(categories[:10], 1):
        mark = "▸" if cat == active else " "
        style = "bold yellow" if cat == active else ""
        table.add_row(f"{i}", Text(f"{mark} {cat}", style=style), str(counts.get(cat, "—")))
    return Panel(table, title="[bold]④ corpus[/bold]", border_style="magenta")


def io_panel(*, last_ms: float, status: int, payload_id: str) -> Panel:
    grid = Table.grid(padding=(0, 1))
    grid.add_column(style="dim")
    grid.add_column()
    grid.add_row("last status", str(status))
    grid.add_row("latency", f"{last_ms:.0f} ms")
    grid.add_row("payload", payload_id[:36])
    return Panel(grid, title="[bold]③ I/O[/bold]", border_style="cyan")


def hits_panel(rows: list[tuple[str, str, str, str]]) -> Panel:
    table = Table(show_header=True, header_style="bold green", expand=True, row_styles=["", "dim"])
    table.add_column("pid", width=11)
    table.add_column("st", width=4)
    table.add_column("conf", width=7)
    table.add_column("evidence", overflow="fold")
    for pid, status, conf, ev in rows[-14:]:
        cstyle = "bold green" if conf and float(conf) >= 0.72 else ""
        table.add_row(pid, status, Text(conf, style=cstyle), ev[:72])
    return Panel(table, title="[bold]⑤ hits / signals[/bold]", border_style="green")


def footer_panel(*, keys: str, hint: str) -> Panel:
    return Panel(
        Text.assemble((keys, "bold"), ("  ·  ", "dim"), (hint, "dim")),
        title="[bold]⑥ controls[/bold]",
        border_style="dim",
    )


def build_live(
    *,
    tool: str,
    target: str,
    category: str,
    progress: str,
    hits: int,
    fired: int,
    phase: str,
    hit_rows: list[tuple[str, str, str, str]],
    dumpable: bool = False,
    silent: int = 0,
    total: int = 0,
    done: int = 0,
    rps: float = 2.0,
    last_ms: float = 0.0,
    last_status: int = 0,
    last_pid: str = "",
    all_categories: list[str] | None = None,
    cat_counts: dict[str, int] | None = None,
) -> RenderableType:
    layout = Layout(name="root")
    layout.split_column(
        Layout(name="top", size=5),
        Layout(name="mid", ratio=1),
        Layout(name="bottom", size=4),
    )
    layout["top"].update(header_panel(tool))
    mid = Layout()
    mid.split_row(
        Layout(name="left", ratio=2),
        Layout(name="right", ratio=3),
    )
    left = Layout()
    left.split_column(Layout(name="tgt", ratio=1), Layout(name="io", size=8))
    left["tgt"].update(
        stats_panel(
            target=target,
            category=category,
            progress=progress,
            hits=hits,
            fired=fired,
            phase=phase,
            dumpable=dumpable,
            silent=silent,
            total=total,
            done=done,
            rps=rps,
        )
    )
    left["io"].update(io_panel(last_ms=last_ms, status=last_status, payload_id=last_pid or "—"))
    right = Layout()
    right.split_column(Layout(name="hits", ratio=2), Layout(name="corp", ratio=1))
    right["hits"].update(hits_panel(hit_rows))
    cats = all_categories or [category]
    right["corp"].update(corpus_panel(categories=cats, active=category, counts=cat_counts))
    mid["left"].update(left)
    mid["right"].update(right)
    layout["mid"].update(mid)
    layout["bottom"].update(
        footer_panel(
            keys="Ctrl+C cancel · q quit (after run) · evidence auto-saved",
            hint=f"{ATTRIBUTION} · diskwatch-style TUI",
        )
    )
    return Panel(layout, border_style="red", title="Tophat runtime", subtitle=phase)