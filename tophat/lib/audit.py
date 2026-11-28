from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REDACT_KEYS = frozenset(
    {"password", "passwd", "cookie", "authorization", "api_key", "apikey", "token", "secret"}
)


@dataclass
class AuditEntry:
    ts: str
    event: str
    detail: dict[str, Any] = field(default_factory=dict)
    attribution: str = "@dntaskmehow"


class AuditLog:
    def __init__(self, root: Path | None) -> None:
        self.root = Path(root) if root else None
        self._path: Path | None = None
        if self.root:
            self.root.mkdir(parents=True, exist_ok=True)
            self._path = self.root / "AUDIT.jsonl"

    def _redact(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k.lower() in REDACT_KEYS:
                    out[k] = "***REDACTED***"
                else:
                    out[k] = self._redact(v)
            return out
        if isinstance(obj, list):
            return [self._redact(x) for x in obj]
        if isinstance(obj, str) and len(obj) > 512:
            return obj[:512] + "…"
        return obj

    def emit(self, event: str, **detail: Any) -> None:
        if not self._path:
            return
        entry = AuditEntry(
            ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            event=event,
            detail=self._redact(detail),
        )
        with self._path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")