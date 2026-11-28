from __future__ import annotations

import re
from dataclasses import dataclass, field

DUMP_HINTS = re.compile(
    r"(?i)(information_schema|schema_name|table_name|column_name|"
    r"union.{0,20}select|sql syntax|mysql_fetch|pg_query|"
    r"odbc|ORA-\d|SQLite|dumpable|qpxzq)"
)


@dataclass
class SilentFinding:
    status: int
    pid: str
    hint: str
    excerpt: str


@dataclass
class SilentInspectState:
    findings: list[SilentFinding] = field(default_factory=list)
    dumpable_signals: int = 0

    @property
    def likely_dumpable(self) -> bool:
        return self.dumpable_signals >= 1


def inspect_response(status: int, pid: str, body: str, state: SilentInspectState) -> None:
    """Run on every response including HTTP 200 — does not block the runner."""
    if not body:
        return
    m = DUMP_HINTS.search(body)
    if m:
        state.dumpable_signals += 1
        state.findings.append(
            SilentFinding(
                status=status,
                pid=pid,
                hint=m.group(0)[:40],
                excerpt=body[max(0, m.start() - 40) : m.end() + 80],
            )
        )
    elif status == 500 and "sql" in body.lower():
        state.dumpable_signals += 1
        state.findings.append(SilentFinding(status, pid, "sql_error_channel", body[:200]))