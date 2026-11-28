from __future__ import annotations

import random
import re


def tamper_chain(payload: str, profile: str = "waf_lite") -> list[str]:
    """Return payload variants for WAF bypass attempts (wire-level mutations)."""
    base = payload
    out = [base]
    if profile == "none":
        return out

    # comment split (MySQL)
    if " " in base and "SELECT" in base.upper():
        out.append(re.sub(r"\s+", "/**/", base))
        out.append(base.replace(" ", "%09"))

    # case randomization
    if len(base) < 200:
        mix = "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(base))
        out.append(mix)

    # URL-friendly doubling for quotes
    out.append(base.replace("'", "%27").replace(" ", "%20"))

    # nested encoding once
    if "%" not in base[:10]:
        from urllib.parse import quote

        out.append(quote(base, safe=""))

    dedup: list[str] = []
    seen: set[str] = set()
    for p in out:
        if p not in seen:
            seen.add(p)
            dedup.append(p)
    return dedup[:8]