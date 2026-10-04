#!/usr/bin/env python
"""
Gera o PDF do relatorio de remediacao a partir de relatorio-remediacao-seguranca.md.

Uso (a partir da raiz do repositorio):

    docs/security-audit/.venv/Scripts/python.exe docs/security-audit/generate-remediation-report.py

O Markdown e a fonte; o PDF e derivado. O relatorio original da auditoria
(relatorio-auditoria-seguranca.pdf) nao e tocado por este script: ele e mantido como
registro historico do estado em que a auditoria foi feita.

Suporta o subconjunto de Markdown usado no relatorio: titulos (#, ##, ###), paragrafos,
listas com "-", tabelas com "|", blocos de codigo com ``` e **negrito** / `codigo` inline.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "relatorio-remediacao-seguranca.md"
TARGET = HERE / "relatorio-remediacao-seguranca.pdf"

INK = colors.HexColor("#1f2933")
MUTED = colors.HexColor("#52606d")
RULE = colors.HexColor("#cbd2d9")
HEAD = colors.HexColor("#243b53")


def styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5,
                          leading=13.5, textColor=INK, alignment=TA_LEFT, spaceAfter=5)
    return {
        "body": body,
        "h1": ParagraphStyle("h1", parent=body, fontName="Helvetica-Bold", fontSize=18,
                             leading=22, textColor=HEAD, spaceBefore=4, spaceAfter=10),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=13.5,
                             leading=17, textColor=HEAD, spaceBefore=12, spaceAfter=6),
        "h3": ParagraphStyle("h3", parent=body, fontName="Helvetica-Bold", fontSize=11,
                             leading=14, textColor=HEAD, spaceBefore=8, spaceAfter=4),
        "bullet": ParagraphStyle("bullet", parent=body, leftIndent=12, bulletIndent=2,
                                 spaceAfter=2),
        "cell": ParagraphStyle("cell", parent=body, fontSize=8.2, leading=10.5, spaceAfter=0),
        "code": ParagraphStyle("code", parent=body, fontName="Courier", fontSize=7.8,
                               leading=10, textColor=INK, backColor=colors.HexColor("#f0f4f8"),
                               leftIndent=4, rightIndent=4, spaceBefore=2, spaceAfter=6),
    }


def inline(text: str) -> str:
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"`([^`]+)`", r'<font face="Courier" size="8.5">\1</font>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    return text


def table(rows: list[list[str]], s: dict[str, ParagraphStyle], width: float) -> Table:
    columns = len(rows[0])
    data = [[Paragraph(inline(cell), s["cell"]) for cell in row] for row in rows]
    # Columns sized by their longest cell, with a floor, so an "ID" column does not take
    # as much room as a column of prose.
    weights = [
        max(12, min(60, max(len(row[c]) for row in rows if c < len(row))))
        for c in range(columns)
    ]
    total = sum(weights)
    t = Table(data, colWidths=[width * w / total for w in weights], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e4e7eb")),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def render(markdown: str) -> list:
    s = styles()
    width = A4[0] - 3.6 * cm
    story: list = []
    lines = markdown.splitlines()
    i = 0
    paragraph: list[str] = []

    def flush() -> None:
        if paragraph:
            story.append(Paragraph(inline(" ".join(paragraph)), s["body"]))
            paragraph.clear()

    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush()
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            story.append(Preformatted("\n".join(block), s["code"]))
        elif line.startswith("|"):
            flush()
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            story.append(table(rows, s, width))
            story.append(Spacer(1, 6))
            continue
        elif line.startswith("### "):
            flush()
            story.append(Paragraph(inline(line[4:]), s["h3"]))
        elif line.startswith("## "):
            flush()
            story.append(Paragraph(inline(line[3:]), s["h2"]))
        elif line.startswith("# "):
            flush()
            story.append(Paragraph(inline(line[2:]), s["h1"]))
        elif line.startswith("- "):
            flush()
            item = [line[2:]]
            while i + 1 < len(lines) and lines[i + 1].startswith("  ") and lines[i + 1].strip():
                i += 1
                item.append(lines[i].strip())
            story.append(Paragraph(inline(" ".join(item)), s["bullet"], bulletText="•"))
        elif not line.strip():
            flush()
        else:
            paragraph.append(line.strip())
        i += 1
    flush()
    return story


def footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(1.8 * cm, 1.1 * cm, "SentinelOps - Relatorio de remediacao de seguranca")
    canvas.drawRightString(A4[0] - 1.8 * cm, 1.1 * cm, f"Pagina {doc.page}")
    canvas.restoreState()


def main() -> int:
    doc = SimpleDocTemplate(str(TARGET), pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title="SentinelOps - Relatorio de remediacao de seguranca")
    doc.build(render(SOURCE.read_text(encoding="utf-8")), onFirstPage=footer, onLaterPages=footer)
    print(f"Gerado: {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
