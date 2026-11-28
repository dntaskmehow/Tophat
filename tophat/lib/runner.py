from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from .oracle import HitVerdict, RTTOracle, evaluate
from .silent_inspect import SilentInspectState, inspect_response


@dataclass
class FireResult:
    pid: str
    title: str
    status: int
    elapsed_ms: float
    verdict: HitVerdict
    url: str
    payload: str = ""
    body_preview: str = ""


class Runner:
    def __init__(
        self,
        url: str,
        *,
        proxy: str | None = None,
        param: str = "q",
        method: str = "GET",
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 25.0,
        insecure: bool = True,
        rps: float = 2.0,
    ) -> None:
        self.url = url
        self.param = param
        self.method = method.upper()
        self.data = data or {}
        self.timeout = timeout
        self.rps = max(0.1, rps)
        self.headers = headers or {}
        self.client_kw = {"verify": not insecure, "timeout": timeout, "follow_redirects": False}
        if proxy:
            self.client_kw["proxy"] = proxy
        self._cancel = False
        self.oracle = RTTOracle()
        self.silent = SilentInspectState()

    def cancel(self) -> None:
        self._cancel = True

    async def _sleep_rate(self) -> None:
        await asyncio.sleep(1.0 / self.rps)

    def _build_request(self, category: str, raw: str) -> tuple[str, str, dict | str | None]:
        if category == "xxe_probe":
            return self.url, self.method, raw
        if category == "deser_rce" and raw.startswith("\\\\x"):
            try:
                body = raw.encode().decode("unicode_escape").encode("latin-1", errors="ignore")
                return self.url, "POST", body
            except Exception:
                return self.url, "POST", raw
        if category == "jndi_inject":
            self.headers["X-Api-Version"] = raw
            self.headers["Referer"] = raw[:200]
            parsed = urlparse(self.url)
            qs = parse_qs(parsed.query, keep_blank_values=True) or {self.param: [""]}
            qs[self.param] = [raw]
            target = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
            return target, self.method, self.data if self.method == "POST" else None
        if category == "fileupload_rce":
            return self.url, "POST", self.data or {"meta": raw[:500]}
        if category == "ssrf_cloud":
            parsed = urlparse(self.url)
            qs = parse_qs(parsed.query, keep_blank_values=True) or {self.param: [""]}
            qs[self.param] = [raw.split("?")[0].split("&")[0]]
            target = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
            return target, "GET", None
        parsed = urlparse(self.url)
        qs = parse_qs(parsed.query, keep_blank_values=True) or {self.param: [""]}
        qs[self.param] = [raw]
        target = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
        sqli_post = category in ("sqli_hint", "cmdi_quote_wrap", "ssti_math", "ssti_el", "json_injection_lite")
        sqli_post = sqli_post or category.startswith("years23_26_")
        if self.method == "POST" and sqli_post:
            return self.url, "POST", {**self.data, self.param: raw}
        return target, "GET", None

    async def fire_one(self, category: str, pid: str, title: str, raw: str) -> FireResult:
        url, method, body = self._build_request(category, raw)
        t0 = time.perf_counter()
        async with httpx.AsyncClient(**self.client_kw) as client:
            if method == "GET":
                r = await client.get(url, headers=self.headers)
            elif isinstance(body, (bytes, bytearray)):
                r = await client.post(url, content=body, headers={**self.headers, "Content-Type": "application/octet-stream"})
            elif category == "xxe_probe":
                r = await client.post(url, content=raw, headers={**self.headers, "Content-Type": "application/xml"})
            elif isinstance(body, dict):
                r = await client.post(url, data=body, headers=self.headers)
            else:
                r = await client.request(method, url, headers=self.headers)
        elapsed = (time.perf_counter() - t0) * 1000
        self.oracle.record(elapsed)
        inspect_response(r.status_code, pid, r.text, self.silent)
        verdict = evaluate(category, raw, r.status_code, r.text, elapsed, self.oracle)
        preview = r.text[:8000] if verdict.fired or verdict.confidence >= 0.4 else ""
        return FireResult(pid, title, r.status_code, elapsed, verdict, str(r.url), raw, preview)

    async def run_category(
        self,
        category: str,
        rows: list[tuple[str, str, str]],
        *,
        max_n: int = 0,
        stop_on_hit: bool = False,
        on_progress=None,
    ) -> list[FireResult]:
        out: list[FireResult] = []
        for i, (pid, title, raw) in enumerate(rows):
            if self._cancel:
                break
            if max_n and i >= max_n:
                break
            await self._sleep_rate()
            res = await self.fire_one(category, pid, title, raw)
            out.append(res)
            if on_progress:
                on_progress(res, i + 1, len(rows))
            if stop_on_hit and res.verdict.fired:
                break
        return out

    def save_session(self, path: Path, category: str, results: list[FireResult]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = {
            "researcher": "dntaskmehow",
            "category": category,
            "url": self.url,
            "results": [
                {
                    "pid": r.pid,
                    "title": r.title,
                    "status": r.status,
                    "elapsed_ms": r.elapsed_ms,
                    "fired": r.verdict.fired,
                    "confidence": r.verdict.confidence,
                    "evidence": r.verdict.evidence,
                    "url": r.url,
                }
                for r in results
            ],
        }
        path.write_text(json.dumps(blob, indent=2) + "\n", encoding="utf-8")
