from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field


@dataclass
class HitVerdict:
    fired: bool
    confidence: float
    evidence: str


@dataclass
class RTTOracle:
    samples: list[float] = field(default_factory=list)

    def record(self, ms: float) -> None:
        self.samples.append(ms)

    def delayed(self, ms: float, expect_ms: int = 5000) -> HitVerdict:
        if len(self.samples) < 3:
            return HitVerdict(False, 0.0, "warming_rtt")
        mean = statistics.mean(self.samples)
        sigma = statistics.pstdev(self.samples) if len(self.samples) > 1 else 50.0
        threshold = max(mean + expect_ms - 3 * sigma, mean * 2)
        if ms > threshold:
            conf = min(1.0, 0.5 + (ms - threshold) / max(expect_ms, 1) * 0.5)
            return HitVerdict(True, conf, f"timing delta {ms:.0f}ms threshold {threshold:.0f}ms")
        return HitVerdict(False, 0.0, f"rtt={ms:.0f}ms")


def evaluate(category: str, payload: str, status: int, body: str, elapsed_ms: float, oracle: RTTOracle) -> HitVerdict:
    low = body.lower()
    if category == "lfi_traversal":
        if "root:" in body or "127.0.0.1" in body or "[boot loader]" in low:
            return HitVerdict(True, 0.95, "lfi file marker")
    if category == "sqli_hint" or "sqli" in category:
        if any(x in low for x in ("syntax", "sql", "xpath", "mysql", "ora-")):
            return HitVerdict(True, 0.9, "sql error leak")
        if "sleep" in payload.lower() and elapsed_ms > 4500:
            return HitVerdict(True, 0.85, "time-based delay")
    if category == "ssti_math" or category == "ssti_el":
        if re.search(r"\b49\b", body) or "7777777" in body:
            return HitVerdict(True, 0.92, "ssti math evaluated")
        if any(x in low for x in ("jinja", "twig", "freemarker", "template")):
            return HitVerdict(True, 0.7, "template error fingerprint")
    if category == "cmdi_quote_wrap":
        if re.search(r"uid=\d+", body) or "www-data" in low:
            return HitVerdict(True, 0.93, "cmdi output marker")
        if "sleep" in payload.lower():
            v = oracle.delayed(elapsed_ms, 9000)
            if v.fired:
                return v
    if category == "jndi_inject":
        if "jndi" in payload.lower():
            return HitVerdict(False, 0.3, "jndi: check OOB separately")
    if category == "xxe_probe":
        if "root:" in body or "&xxe;" in payload and len(body) > 200:
            return HitVerdict(True, 0.88, "xxe entity expansion hint")
    if category == "ssrf_cloud":
        if any(x in body for x in ("ami-", "instance-id", "AccessKeyId", "computeMetadata")):
            return HitVerdict(True, 0.97, "cloud metadata marker")
    if category == "deser_rce":
        if any(x in low for x in ("objectinputstream", "unserialize", "pickle", "binaryformatter")):
            return HitVerdict(True, 0.8, "deserialization error path")
    if category == "fileupload_rce":
        if status in (200, 201) and "upload" in low:
            return HitVerdict(True, 0.6, "upload accepted")
        if status >= 500:
            return HitVerdict(True, 0.55, f"http_{status}")
    if "sleep" in payload.lower() or "SLEEP" in payload:
        return oracle.delayed(elapsed_ms)
    return HitVerdict(False, 0.0, "no signal")
