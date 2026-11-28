from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .evidence import EvidenceStore
from .tophat_dump import run_tophat_dump_model


@dataclass
class ExfilReport:
    probe_hits: int = 0
    beustq_dumpable: bool = False
    extract_ran: bool = False
    dump: DumpReport | None = None
    ok: bool = False
    notes: list[str] = field(default_factory=list)


def run_exfil_pipeline(
    *,
    url: str,
    param: str,
    method: str,
    headers: dict[str, str],
    store: EvidenceStore,
    audit: AuditLog,
    json_login: bool = False,
    json_key: str = "username",
    json_template: dict[str, Any] | None = None,
    data: dict[str, str] | None = None,
    dbms: str = "",
    proxy: str = "",
    skip_beustq: bool = False,
    skip_extract: bool = False,
    dump_limit: int = 50,
    do_tables: bool = True,
    do_columns: bool = True,
    do_dump: bool = True,
) -> ExfilReport:
    """Start-to-finish native exfil: BEUSTQ + TophatExtract in sqlmap-style dump phases."""
    report = ExfilReport()
    audit.emit("exfil_start", url=url, param=param, method=method, dbms=dbms or "auto")

    if json_login:
        method_u = "POST"
        tmpl = json_template or {"username": "admin", "password": "test"}
        inj_param = json_key
    else:
        method_u = method
        tmpl = json_template
        inj_param = param

    dump = run_tophat_dump_model(
        url,
        param=inj_param,
        method=method_u,
        data=data,
        headers=headers,
        json_template=tmpl,
        dbms_hint=dbms,
        proxy=proxy or None,
        store=store,
        dump_dir=store.root,
        do_tables=do_tables,
        do_columns=do_columns,
        do_dump=do_dump,
        skip_beustq=skip_beustq,
        skip_extract=skip_extract,
        dump_limit=dump_limit,
    )
    report.dump = dump
    report.beustq_dumpable = bool(dump.beustq and dump.beustq.dumpable)
    report.extract_ran = dump.extract is not None
    report.ok = dump.ok
    audit.emit(
        "tophat_dump_done",
        ok=dump.ok,
        phases=len(dump.phases),
        plaintext=len(dump.plaintext_paths),
    )
    store.record_plain(
        "EXFIL_SUMMARY.txt",
        "\n".join(
            [
                "@dntaskmehow · Tophat exfil (native dump model)",
                f"url={url}",
                f"dump_ok={dump.ok}",
                f"beustq_dumpable={report.beustq_dumpable}",
                f"extract_ran={report.extract_ran}",
                "phases: " + ", ".join(p.phase for p in dump.phases),
            ]
        ),
    )
    return report