#!/usr/bin/env python3
"""Build ARTICLE_TOPHAT_MEDIUM_DEVTO.docx from the companion markdown (simple parser)."""
from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.shared import Pt

HERE = Path(__file__).resolve().parent
MD = HERE / "ARTICLE_TOPHAT_MEDIUM.md"
OUT = HERE / "ARTICLE_TOPHAT_MEDIUM.docx"


def strip_frontmatter(text: str) -> str:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            return text[end + 4 :].lstrip()
    return text


def add_runs_with_bold(paragraph, text: str) -> None:
    parts = re.split(r"(\*\*[^*]+\*\*)", text)
    for part in parts:
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        else:
            paragraph.add_run(part)


def main() -> None:
    raw = strip_frontmatter(MD.read_text(encoding="utf-8"))
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)

    in_code = False
    code_lines: list[str] = []

    for line in raw.splitlines():
        if line.strip().startswith("```"):
            if in_code:
                p = doc.add_paragraph()
                run = p.add_run("\n".join(code_lines))
                run.font.name = "Consolas"
                run.font.size = Pt(9)
                code_lines = []
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if line.startswith("# "):
            doc.add_heading(line[2:].strip(), level=0)
        elif line.startswith("## "):
            doc.add_heading(line[3:].strip(), level=1)
        elif line.startswith("### "):
            doc.add_heading(line[4:].strip(), level=2)
        elif line.startswith("|") and "|" in line[1:]:
            p = doc.add_paragraph()
            add_runs_with_bold(p, line)
        elif line.strip() == "---":
            doc.add_paragraph("—" * 40)
        elif line.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            add_runs_with_bold(p, line[2:].strip())
        elif re.match(r"^\d+\.\s", line):
            p = doc.add_paragraph(style="List Number")
            add_runs_with_bold(p, re.sub(r"^\d+\.\s", "", line).strip())
        elif line.strip():
            p = doc.add_paragraph()
            add_runs_with_bold(p, line.strip())
        else:
            doc.add_paragraph("")

    doc.save(OUT)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()