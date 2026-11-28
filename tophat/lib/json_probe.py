from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .oracle import RTTOracle, evaluate

CANARY = "rce_canary_7f3a"


def clean_sqli_payload(raw: str) -> str:
    if "&seq=" in raw:
        return raw.split("&seq=")[0]
    if "&" in raw and not raw.startswith(("http", "%")):
        return raw.split("&")[0]
    return raw


@dataclass
class ProbeResult:
    pid: str
    title: str
    hit: bool
    evidence: str
    status: int
    length: int
    elapsed_ms: float
    payload: str
    confidence: float = 0.0


def _body_for_field(field: str, value: str, template: dict[str, Any] | None) -> dict[str, Any] | str:
    if value == "__JPP_DUP__":
        esc = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'{{"{field}":"baseline","{field}":"{esc}"}}'
    base = dict(template or {"username": "admin", "password": "test"})
    base[field] = value
    return base


def _request(
    client: httpx.Client,
    url: str,
    method: str,
    headers: dict[str, str],
    field: str,
    value: str,
    template: dict[str, Any] | None,
) -> tuple[int, str, float]:
    body = _body_for_field(field, value, template)
    t0 = time.perf_counter()
    hdrs = {**headers, "Content-Type": "application/json"}
    if isinstance(body, str):
        r = client.request(method, url, content=body.encode(), headers=hdrs)
    else:
        r = client.request(method, url, json=body, headers=hdrs)
    elapsed = (time.perf_counter() - t0) * 1000
    return r.status_code, r.text, elapsed


def _fingerprint(status: int, text: str) -> str:
    digest = hashlib.sha256(text.encode(errors="replace")).hexdigest()[:16]
    return f"{status}:{len(text)}:{digest}"


def run_json_probe(
    url: str,
    rows: list[tuple[str, str, str]],
    *,
    field: str = "username",
    method: str = "POST",
    headers: dict[str, str] | None = None,
    template: dict[str, Any] | None = None,
    timeout: float = 25.0,
    insecure: bool = True,
    proxy: str | None = None,
) -> list[ProbeResult]:
    headers = headers or {}
    template = template or {"username": "admin", "password": "test"}
    client_kw: dict[str, Any] = {"verify": not insecure, "timeout": timeout}
    if proxy:
        client_kw["proxy"] = proxy

    results: list[ProbeResult] = []
    oracle = RTTOracle()
    by_id = {pid: (title, raw) for pid, title, raw in rows}

    with httpx.Client(**client_kw) as client:
        base_status, base_text, _ = _request(client, url, method, headers, field, "baseline_probe", template)
        base_fp = _fingerprint(base_status, base_text)

        # Boolean pairs first
        for true_id, false_id in (("SQLI-001", "SQLI-002"), ("SQLI-003", "SQLI-004")):
            if true_id in by_id and false_id in by_id:
                t_title, t_raw = by_id[true_id]
                f_title, f_raw = by_id[false_id]
                true_pl = clean_sqli_payload(t_raw)
                false_pl = clean_sqli_payload(f_raw)
                st_t, tx_t, ms_t = _request(client, url, method, headers, field, true_pl, template)
                st_f, tx_f, ms_f = _request(client, url, method, headers, field, false_pl, template)
                fp_t, fp_f = _fingerprint(st_t, tx_t), _fingerprint(st_f, tx_f)
                hit = fp_t != fp_f and (fp_t != base_fp or fp_f != base_fp)
                status_delta = st_t != st_f
                len_delta = abs(len(tx_t) - len(tx_f)) > 8
                conf = 0.88 if hit and (status_delta or len_delta) else (0.55 if hit else 0.0)
                if hit and not (status_delta or len_delta) and "sql" not in tx_t.lower():
                    conf = 0.42
                    hit = conf >= 0.72
                ev = f"boolean true={fp_t} false={fp_f} base={base_fp}"
                use_id, use_title, use_st, use_tx, use_ms, use_pl = (
                    (true_id, t_title, st_t, tx_t, ms_t, true_pl)
                    if conf >= 0.72
                    else (false_id, f_title, st_f, tx_f, ms_f, false_pl)
                )
                results.append(
                    ProbeResult(use_id, use_title, conf >= 0.72, ev, use_st, len(use_tx), use_ms, use_pl, conf)
                )

        done_ids = {"SQLI-001", "SQLI-002", "SQLI-003", "SQLI-004"}
        for pid, title, raw in rows:
            if pid in done_ids:
                continue
            payload = clean_sqli_payload(raw) if pid.startswith("SQLI") else raw
            status, text, ms = _request(client, url, method, headers, field, payload, template)
            if pid.startswith("CMDI"):
                hit = CANARY in text
                ev = "canary reflected" if hit else "no canary"
                conf = 0.92 if hit else 0.0
            elif pid.startswith("JPP"):
                hit = _fingerprint(status, text) != base_fp
                ev = "jpp fingerprint shift"
                conf = 0.75 if hit else 0.0
            else:
                verdict = evaluate("sqli_hint", payload, status, text, ms, oracle)
                hit = verdict.fired
                ev = verdict.evidence
                conf = verdict.confidence
                if hit and conf < 0.5 and "error" in ev.lower():
                    conf = 0.4
                    hit = False
            results.append(ProbeResult(pid, title, hit, ev, status, len(text), ms, payload, conf))

    return results