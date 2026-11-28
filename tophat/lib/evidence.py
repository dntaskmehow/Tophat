from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


ATTRIBUTION = "@dntaskmehow"


@dataclass
class HitRecord:
    pid: str
    title: str
    category: str
    url: str
    status: int
    elapsed_ms: float
    confidence: float
    evidence: str
    payload: str = ""
    body_excerpt: str = ""
    request_url: str = ""
    mode: str = "http"


@dataclass
class EvidenceSession:
    attribution: str = ATTRIBUTION
    tool: str = "Tophat"
    target: str = ""
    started: str = ""
    hits: list[HitRecord] = field(default_factory=list)
    extract_files: list[str] = field(default_factory=list)


class EvidenceStore:
    def __init__(self, root: Path, tool: str = "Tophat") -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "hits").mkdir(exist_ok=True)
        (self.root / "extract").mkdir(exist_ok=True)
        (self.root / "responses").mkdir(exist_ok=True)
        self.session = EvidenceSession(tool=tool, target="", started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def set_target(self, url: str) -> None:
        self.session.target = url

    def record_hit(self, rec: HitRecord) -> Path:
        self.session.hits.append(rec)
        safe = rec.pid.replace("/", "_")
        body_path = self.root / "responses" / f"{safe}.txt"
        body_path.write_text(rec.body_excerpt or "", encoding="utf-8", errors="replace")
        meta = asdict(rec)
        meta["body_file"] = str(body_path)
        meta["attribution"] = ATTRIBUTION
        path = self.root / "hits" / f"{safe}.json"
        path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        self._flush_index()
        return path

    def record_extract(self, name: str, content: str) -> Path:
        p = self.root / "extract" / name
        p.write_text(content, encoding="utf-8", errors="replace")
        self.session.extract_files.append(str(p))
        self._flush_index()
        return p

    def record_plain(self, name: str, content: str) -> Path:
        p = self.root / name
        p.write_text(content, encoding="utf-8", errors="replace")
        return p

    def _flush_index(self) -> None:
        idx = self.root / "EVIDENCE_INDEX.json"
        idx.write_text(json.dumps(asdict(self.session), indent=2), encoding="utf-8")
        summary = [
            f"{ATTRIBUTION} · {self.session.tool}",
            f"target: {self.session.target}",
            f"hits: {len(self.session.hits)}",
            f"extract artifacts: {len(self.session.extract_files)}",
            "",
        ]
        for h in self.session.hits:
            summary.append(f"● {h.pid} conf={h.confidence:.2f} {h.evidence[:80]}")
        (self.root / "INSPECT_SUMMARY.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")

    @staticmethod
    def from_fire(pid: str, title: str, category: str, url: str, status: int, ms: float, conf: float, evidence: str, body: str, req_url: str, payload: str = "") -> HitRecord:
        return HitRecord(
            pid=pid,
            title=title,
            category=category,
            url=url,
            status=status,
            elapsed_ms=ms,
            confidence=conf,
            evidence=evidence,
            payload=payload,
            body_excerpt=body[:8000],
            request_url=req_url,
        )