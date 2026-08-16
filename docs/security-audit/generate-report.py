#!/usr/bin/env python
"""
Gerador do relatorio de auditoria de seguranca do SentinelOps.

Uso (a partir da raiz do repositorio):

    docs/security-audit/.venv/Scripts/python.exe docs/security-audit/generate-report.py

ou, em ambientes POSIX:

    docs/security-audit/.venv/bin/python docs/security-audit/generate-report.py

O conteudo vive em findings.py e issues.py, de modo que o relatorio pode ser regenerado
depois de corrigir um achado sem mexer na diagramacao.

Dependencias (instaladas no virtualenv local, nunca no sistema):
    reportlab, matplotlib
"""

from __future__ import annotations

import os
import re
import sys
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from findings import (  # noqa: E402
    AUDIT_DATE,
    COMMIT,
    COVERAGE,
    FINDINGS,
    LIMITATIONS,
    METHODOLOGY,
    NOT_APPLICABLE,
    PROJECT,
    RECOMMENDATIONS,
    SCOPE,
    SEVERITY_COLORS,
    STACK,
    STRENGTHS,
)
from issues import ISSUES  # noqa: E402

OUTPUT = HERE / "relatorio-auditoria-seguranca.pdf"

PAGE_W, PAGE_H = A4
MARGIN = 2 * cm

INK = colors.HexColor("#0F172A")
MUTED = colors.HexColor("#475569")
RULE = colors.HexColor("#CBD5E1")
PANEL = colors.HexColor("#F1F5F9")
ACCENT = colors.HexColor("#1E3A8A")

SEVERITY_ORDER = ["Critica", "Alta", "Media", "Baixa"]


# ---------------------------------------------------------------------------
# Estilos
# ---------------------------------------------------------------------------

def build_styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    s: dict[str, ParagraphStyle] = {}

    s["title"] = ParagraphStyle(
        "title", parent=base["Title"], fontName="Helvetica-Bold",
        fontSize=26, leading=31, textColor=colors.white, alignment=TA_LEFT,
    )
    s["subtitle"] = ParagraphStyle(
        "subtitle", parent=base["Normal"], fontName="Helvetica",
        fontSize=12.5, leading=17, textColor=colors.HexColor("#DBEAFE"),
    )
    s["h1"] = ParagraphStyle(
        "h1", parent=base["Heading1"], fontName="Helvetica-Bold",
        fontSize=17, leading=21, textColor=ACCENT, spaceBefore=2, spaceAfter=9,
    )
    s["h2"] = ParagraphStyle(
        "h2", parent=base["Heading2"], fontName="Helvetica-Bold",
        fontSize=12.5, leading=16, textColor=INK, spaceBefore=12, spaceAfter=5,
    )
    s["h3"] = ParagraphStyle(
        "h3", parent=base["Heading3"], fontName="Helvetica-Bold",
        fontSize=10.5, leading=14, textColor=INK, spaceBefore=8, spaceAfter=3,
    )
    s["body"] = ParagraphStyle(
        "body", parent=base["Normal"], fontName="Helvetica",
        fontSize=9.6, leading=14.2, textColor=INK, alignment=TA_JUSTIFY, spaceAfter=6,
    )
    s["small"] = ParagraphStyle(
        "small", parent=s["body"], fontSize=8.6, leading=12.2, textColor=MUTED,
    )
    s["cell"] = ParagraphStyle(
        "cell", parent=base["Normal"], fontName="Helvetica",
        fontSize=8.5, leading=11.6, textColor=INK, alignment=TA_LEFT,
    )
    s["cellhead"] = ParagraphStyle(
        "cellhead", parent=s["cell"], fontName="Helvetica-Bold", textColor=colors.white,
    )
    s["mono"] = ParagraphStyle(
        "mono", parent=base["Normal"], fontName="Courier",
        fontSize=7.6, leading=10.2, textColor=INK,
    )
    s["path"] = ParagraphStyle(
        "path", parent=base["Normal"], fontName="Courier-Bold",
        fontSize=8.1, leading=11, textColor=colors.HexColor("#0C4A6E"),
        # Caminhos de arquivo sao "palavras" longas demais para a coluna; sem isto o
        # ReportLab deixaria a celula transbordar em vez de quebrar.
        splitLongWords=1, wordWrap="CJK",
    )
    s["chip"] = ParagraphStyle(
        "chip", parent=base["Normal"], fontName="Helvetica-Bold",
        fontSize=8, leading=10.5, textColor=colors.white, alignment=1,
    )
    return s


def esc(text: str) -> str:
    """Escapa para os mini-tags do ReportLab."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def wrap_code(text: str, width: int = 88) -> str:
    """
    Quebra linhas de codigo longas para que nunca estourem a largura da pagina.

    Preformatted nao quebra sozinho; sem isto, um snippet longo vaza para fora da
    margem direita.
    """
    out: list[str] = []
    for line in text.splitlines():
        while len(line) > width:
            cut = line.rfind(" ", 0, width)
            if cut < width // 2:
                cut = width
            out.append(line[:cut])
            line = "    " + line[cut:].lstrip()
        out.append(line)
    return "\n".join(out)


def break_path(text: str) -> str:
    """
    Caminhos longos sao quebrados pelo proprio ReportLab (splitLongWords no estilo
    "path"). Inserir U+200B aqui parecia natural, mas as fontes base-14 nao possuem esse
    glifo e o ReportLab desenha um quadrado .notdef no lugar - visivel no PDF.
    """
    return esc(text)


# ---------------------------------------------------------------------------
# Graficos
# ---------------------------------------------------------------------------

def donut_by_severity(path: Path) -> None:
    counts = Counter(f["severity"] for f in FINDINGS)
    labels, values, cols = [], [], []
    for sev in SEVERITY_ORDER:
        if counts.get(sev):
            labels.append(f"{sev} ({counts[sev]})")
            values.append(counts[sev])
            cols.append(SEVERITY_COLORS[sev])

    fig, ax = plt.subplots(figsize=(4.5, 3.4), dpi=220)
    wedges, _ = ax.pie(
        values, colors=cols, startangle=90,
        wedgeprops={"width": 0.42, "edgecolor": "white", "linewidth": 2.2},
    )
    ax.text(0, 0.1, str(sum(values)), ha="center", va="center",
            fontsize=25, fontweight="bold", color="#0F172A")
    ax.text(0, -0.24, "achados", ha="center", va="center", fontsize=10, color="#475569")
    ax.legend(wedges, labels, loc="center left", bbox_to_anchor=(1.0, 0.5),
              frameon=False, fontsize=9.5)
    ax.set(aspect="equal")
    fig.tight_layout()
    fig.savefig(path, transparent=True, bbox_inches="tight")
    plt.close(fig)


def bars_by_category(path: Path) -> None:
    counts = Counter(f["category"] for f in FINDINGS)
    order = sorted(counts, key=lambda c: c)

    # Rotulos curtos: o nome completo da categoria nao cabe no eixo.
    short = {
        "1. Isolamento de tenant": "1. Isolamento\nde tenant",
        "3. IDOR / autorizacao de objeto": "3. IDOR /\nobjeto",
        "4. Segredos e padroes inseguros": "4. Segredos e\npadroes inseguros",
        "5. Entrada nao sanitizada": "5. Entrada nao\nsanitizada",
    }
    labels = [short.get(c, c) for c in order]
    values = [counts[c] for c in order]

    # Cor da barra = severidade mais alta encontrada na categoria.
    def worst(cat: str) -> str:
        sevs = [f["severity"] for f in FINDINGS if f["category"] == cat]
        for sev in SEVERITY_ORDER:
            if sev in sevs:
                return SEVERITY_COLORS[sev]
        return "#2563EB"

    fig, ax = plt.subplots(figsize=(7.0, 3.0), dpi=220)
    bars = ax.bar(labels, values, color=[worst(c) for c in order], width=0.55)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.08, str(value),
                ha="center", va="bottom", fontsize=11, fontweight="bold", color="#0F172A")

    ax.set_ylim(0, max(values) + 0.85)
    ax.set_ylabel("Achados", fontsize=9.5, color="#475569")
    ax.tick_params(axis="x", labelsize=9, colors="#0F172A")
    ax.tick_params(axis="y", labelsize=9, colors="#475569")
    ax.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color("#CBD5E1")
    ax.spines["bottom"].set_color("#CBD5E1")
    ax.grid(axis="y", color="#E2E8F0", linewidth=0.8)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, transparent=True, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Componentes
# ---------------------------------------------------------------------------

def chip(severity: str, s: dict[str, ParagraphStyle]) -> Table:
    t = Table([[Paragraph(severity.upper(), s["chip"])]], colWidths=[1.85 * cm], rowHeights=[0.52 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEVERITY_COLORS[severity])),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 1),
        ("RIGHTPADDING", (0, 0), (-1, -1), 1),
        ("TOPPADDING", (0, 0), (-1, -1), 1),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
        ("ROUNDEDCORNERS", [3, 3, 3, 3]),
    ]))
    return t


# Altura util de uma pagina do corpo, em pontos. Um bloco maior que isto nunca cabe
# dentro de uma celula de tabela e precisa ser emitido como flowable divisivel.
MAX_BOXED_CODE_HEIGHT = 560


def code_block(text: str, s: dict[str, ParagraphStyle], width: float):
    """
    Bloco de codigo.

    Blocos curtos ganham moldura e fundo, o que exige uma Table - e uma celula de tabela
    nao se divide entre paginas. Blocos longos (as issues do GitHub, que passam de uma
    pagina) sao emitidos como Preformatted puro, que se divide normalmente; o recuo a
    esquerda mantem a distincao visual sem a moldura.
    """
    wrapped = wrap_code(text)
    line_count = len(wrapped.splitlines())
    estimated = line_count * s["mono"].leading + 12

    if estimated > MAX_BOXED_CODE_HEIGHT:
        style = ParagraphStyle(
            "mono-long", parent=s["mono"],
            leftIndent=8, rightIndent=4,
            borderWidth=0, backColor=colors.HexColor("#F8FAFC"),
            borderPadding=(6, 7, 6, 7),
        )
        return Preformatted(wrapped, style)

    t = Table([[Preformatted(wrapped, s["mono"])]], colWidths=[width])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def kv_table(rows: list[tuple[str, str]], s: dict[str, ParagraphStyle],
             width: float, key_w: float) -> Table:
    data = [[Paragraph(f"<b>{esc(k)}</b>", s["cell"]), Paragraph(esc(v), s["cell"])] for k, v in rows]
    t = Table(data, colWidths=[key_w, width - key_w])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, PANEL]),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


# ---------------------------------------------------------------------------
# Template de pagina
# ---------------------------------------------------------------------------

class Report(BaseDocTemplate):
    def __init__(self, path: str, **kw):
        super().__init__(path, pagesize=A4,
                         leftMargin=MARGIN, rightMargin=MARGIN,
                         topMargin=MARGIN, bottomMargin=MARGIN, **kw)

        frame_cover = Frame(0, 0, PAGE_W, PAGE_H, id="cover",
                            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        frame_body = Frame(MARGIN, MARGIN + 0.9 * cm,
                           PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN - 1.5 * cm, id="body")

        self.addPageTemplates([
            PageTemplate(id="Cover", frames=[frame_cover], onPage=self._cover_bg),
            PageTemplate(id="Body", frames=[frame_body], onPage=self._chrome),
        ])

    def _cover_bg(self, canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(ACCENT)
        canvas.rect(0, PAGE_H - 11.2 * cm, PAGE_W, 11.2 * cm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor("#B91C1C"))
        canvas.rect(0, PAGE_H - 11.5 * cm, PAGE_W, 0.3 * cm, stroke=0, fill=1)
        canvas.restoreState()

    def _chrome(self, canvas, doc) -> None:
        canvas.saveState()
        # Cabecalho
        canvas.setFont("Helvetica", 7.8)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, PAGE_H - MARGIN + 0.38 * cm,
                          f"Relatorio de Auditoria de Seguranca - {PROJECT}")
        canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - MARGIN + 0.38 * cm, AUDIT_DATE)
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN, PAGE_H - MARGIN + 0.18 * cm, PAGE_W - MARGIN, PAGE_H - MARGIN + 0.18 * cm)

        # Rodape
        canvas.line(MARGIN, MARGIN + 0.62 * cm, PAGE_W - MARGIN, MARGIN + 0.62 * cm)
        canvas.setFont("Helvetica", 7.8)
        canvas.drawString(MARGIN, MARGIN + 0.24 * cm, f"Confidencial - revisao {COMMIT}")
        canvas.drawRightString(PAGE_W - MARGIN, MARGIN + 0.24 * cm, f"Pagina {doc.page - 1}")
        canvas.restoreState()


# ---------------------------------------------------------------------------
# Secoes
# ---------------------------------------------------------------------------

def cover(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Spacer(1, 2.6 * cm))

    inner = width
    head = Table(
        [[Paragraph(f"Relatorio de Auditoria<br/>de Seguranca<br/><font size=20>{PROJECT}</font>", s["title"])]],
        colWidths=[inner],
    )
    head.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), MARGIN),
                              ("RIGHTPADDING", (0, 0), (-1, -1), MARGIN),
                              ("TOPPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    story.append(head)
    story.append(Spacer(1, 0.55 * cm))

    sub = Table(
        [[Paragraph(
            f"Plataforma multi-tenant de resposta a incidentes<br/>"
            f"{AUDIT_DATE} &nbsp;&middot;&nbsp; revisao <font face='Courier'>{COMMIT}</font>",
            s["subtitle"])]],
        colWidths=[inner],
    )
    sub.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), MARGIN),
                             ("RIGHTPADDING", (0, 0), (-1, -1), MARGIN),
                             ("TOPPADDING", (0, 0), (-1, -1), 0)]))
    story.append(sub)
    # A faixa azul ocupa os 11,5 cm superiores (ver Report._cover_bg). O conteudo abaixo
    # precisa comecar depois dela, senao o titulo "Escopo auditado" fica por baixo da
    # faixa e do filete vermelho.
    story.append(Spacer(1, 5.1 * cm))

    body_w = width - 2 * MARGIN

    def framed(flowable):
        t = Table([[flowable]], colWidths=[width])
        t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), MARGIN),
                               ("RIGHTPADDING", (0, 0), (-1, -1), MARGIN),
                               ("TOPPADDING", (0, 0), (-1, -1), 0),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        return t

    story.append(framed(Paragraph("Escopo auditado", s["h2"])))
    story.append(framed(Paragraph(esc(SCOPE), s["body"])))
    story.append(Spacer(1, 0.3 * cm))

    story.append(framed(Paragraph("Stack detectado", s["h2"])))
    story.append(framed(kv_table(STACK, s, body_w, 3.7 * cm)))

    story.append(NextPageTemplate("Body"))
    story.append(PageBreak())


def methodology(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Paragraph("Metodologia", s["h1"]))
    story.append(Paragraph(
        "Cada categoria do roteiro de auditoria foi mapeada para o mecanismo equivalente no "
        "stack detectado antes da analise. Onde a categoria nao possui equivalente neste "
        "projeto, isso e declarado explicitamente em vez de forcar um achado.", s["body"]))
    story.append(Spacer(1, 0.15 * cm))

    rows = [[Paragraph(f"<b>{esc(name)}</b>", s["cell"]), Paragraph(esc(text), s["cell"])]
            for name, text in METHODOLOGY]
    t = Table(rows, colWidths=[4.6 * cm, width - 4.6 * cm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, PANEL]),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(PageBreak())


def executive_summary(story: list, s: dict[str, ParagraphStyle], width: float,
                      donut: Path, bars: Path) -> None:
    from reportlab.platypus import Image

    counts = Counter(f["severity"] for f in FINDINGS)
    story.append(Paragraph("Sumario executivo", s["h1"]))

    story.append(Paragraph(
        f"A auditoria identificou <b>{len(FINDINGS)} achados verificados</b>, nenhum deles "
        f"critico ou alto. O risco concentra-se em <b>padroes de configuracao inseguros</b> "
        f"— superficies que ficam abertas quando uma variavel opcional nao e definida — e "
        f"nao em falhas do modelo de autorizacao. "
        f"O isolamento de tenant, que e o controle mais importante desta aplicacao, foi "
        f"auditado exaustivamente e mostrou-se consistente: das 165 chamadas de acesso a "
        f"dados, apenas um endpoint de agregacao escapa ao padrao, e sem expor registros de "
        f"outro cliente.", s["body"]))

    cards = []
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        cards.append([
            Paragraph(f"<font color='{SEVERITY_COLORS[sev]}' size=19><b>{n}</b></font>", s["cell"]),
            Paragraph(f"<font color='#475569' size=8>{sev.upper()}</font>", s["cell"]),
        ])
    grid = Table([[c[0] for c in cards], [c[1] for c in cards]], colWidths=[width / 4] * 4)
    grid.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.white),
        ("TOPPADDING", (0, 0), (-1, 0), 9),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
    ]))
    story.append(Spacer(1, 0.15 * cm))
    story.append(grid)
    story.append(Spacer(1, 0.5 * cm))

    # Dimensionados para que os dois graficos caibam na mesma pagina: caso contrario o
    # grafico de barras fica orfao numa pagina propria, com uma lacuna grande acima.
    donut_img = Image(str(donut), width=10.4 * cm, height=7.2 * cm, kind="proportional")
    donut_img.hAlign = "CENTER"
    bars_img = Image(str(bars), width=15.4 * cm, height=6.8 * cm, kind="proportional")
    bars_img.hAlign = "CENTER"

    story.append(KeepTogether([Paragraph("Achados por severidade", s["h2"]), donut_img]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(KeepTogether([Paragraph("Achados por categoria", s["h2"]), bars_img]))

    story.append(PageBreak())

    story.append(Paragraph("Avaliacao geral de risco", s["h2"]))
    story.append(Paragraph(
        "Nenhum achado permite a um atacante remoto e nao autenticado ler ou alterar dados de "
        "um cliente. As duas exposicoes alcancaveis sem autenticacao (<b>F2</b> e <b>F3</b>) "
        "divulgam dados tecnicos e agregados, nao registros. Os achados de maior consequencia "
        "potencial (<b>F4</b> e <b>F5</b>) dependem de erro de operacao — usar o compose de "
        "desenvolvimento em producao, ou executar o seed contra um banco real — e nao de uma "
        "acao do atacante. O unico achado acionavel por um cliente legitimo com impacto sobre "
        "os demais e <b>F7</b>, cuja consequencia e disponibilidade, nao confidencialidade.",
        s["body"]))
    story.append(Paragraph(
        "O padrao dominante entre os achados e o mesmo: um mecanismo de defesa existe e esta "
        "corretamente implementado, mas a sua ativacao e opcional ou esta condicionada a um "
        "sinal que pode nao estar presente. A validacao de ambiente rejeita segredos "
        "placeholder, porem so quando <font face='Courier'>NODE_ENV=production</font>; o seed "
        "protege o banco, porem olhando a mesma variavel em vez do alvo; a autenticacao de "
        "<font face='Courier'>/metrics</font> existe, porem so quando um token opcional foi "
        "definido. A remediacao, em quase todos os casos, consiste em tornar obrigatorio o "
        "que hoje e opcional.", s["body"]))

    story.append(Paragraph("Limitacoes desta auditoria", s["h2"]))
    for item in LIMITATIONS:
        story.append(Paragraph(f"&bull; {esc(item)}", s["body"]))

    story.append(PageBreak())


def strengths_and_weaknesses(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Paragraph("Pontos fortes e fragilidades", s["h1"]))

    story.append(Paragraph("Pontos fortes verificados", s["h2"]))
    story.append(Paragraph(
        "Os itens abaixo foram conferidos no codigo, com arquivo e linha, e nao inferidos da "
        "documentacao do projeto.", s["small"]))
    story.append(Spacer(1, 0.1 * cm))

    rows = []
    for name, detail in STRENGTHS:
        rows.append([
            Paragraph(f"<font color='#059669'><b>&#10003;</b></font>", s["cell"]),
            Paragraph(f"<b>{esc(name)}</b><br/><font size=8 color='#475569'>{esc(detail)}</font>", s["cell"]),
        ])
    t = Table(rows, colWidths=[0.7 * cm, width - 0.7 * cm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#F0FDF4")]),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(PageBreak())
    story.append(Paragraph("Fragilidades centrais", s["h2"]))
    story.append(Paragraph(
        "Apenas riscos efetivamente verificados. Nao sao listadas aqui melhorias meramente "
        "teoricas.", s["small"]))
    story.append(Spacer(1, 0.15 * cm))

    weaknesses = [
        ("Defesas condicionadas a um sinal opcional",
         "A rejeicao de segredos placeholder, a protecao do seed e a autenticacao de /metrics "
         "e /docs dependem de NODE_ENV ou de uma variavel opcional. Em todos os tres casos o "
         "mecanismo esta implementado corretamente e pode simplesmente nao ser acionado "
         "(F2, F3, F4, F5)."),
        ("Entrada de usuario usada como rotulo de metrica",
         "O campo source de POST /v1/alerts chega sem normalizacao ao rotulo de um contador "
         "Prometheus, o que permite crescimento ilimitado de series em memoria e injeta "
         "marcacao numa resposta servida como HTML (F6, F7)."),
        ("Duas verificacoes de posse ausentes fora do caminho principal",
         "O endpoint de profundidade de filas nao recebe o tenant e o logout nao confere o "
         "dono do refresh token. Ambos estao fora do padrao seguido com consistencia pelo "
         "restante do codigo (F1, F8)."),
    ]
    rows = []
    for name, detail in weaknesses:
        rows.append([
            Paragraph("<font color='#D97706'><b>!</b></font>", s["cell"]),
            Paragraph(f"<b>{esc(name)}</b><br/><font size=8 color='#475569'>{esc(detail)}</font>", s["cell"]),
        ])
    t = Table(rows, colWidths=[0.7 * cm, width - 0.7 * cm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#FFFBEB")]),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph("Categorias nao aplicaveis", s["h2"]))
    for name, detail in NOT_APPLICABLE:
        story.append(Paragraph(f"<b>{esc(name)}</b>", s["h3"]))
        story.append(Paragraph(esc(detail), s["body"]))

    story.append(PageBreak())


def findings_table(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Paragraph("Achados detalhados", s["h1"]))
    story.append(Paragraph(
        "Tabela sintetica; o detalhamento de cada achado, com trecho de codigo e condicoes de "
        "exploracao, segue nas paginas seguintes.", s["small"]))
    story.append(Spacer(1, 0.2 * cm))

    by_cat: dict[str, list] = {}
    for f in FINDINGS:
        by_cat.setdefault(f["category"], []).append(f)

    col_w = [1.35 * cm, 2.0 * cm, 5.3 * cm, width - 1.35 * cm - 2.0 * cm - 5.3 * cm]

    for cat in sorted(by_cat):
        story.append(Paragraph(esc(f"Categoria {cat}"), s["h2"]))

        data = [[
            Paragraph("ID", s["cellhead"]),
            Paragraph("Severidade", s["cellhead"]),
            Paragraph("Arquivo:Linha", s["cellhead"]),
            Paragraph("Descricao", s["cellhead"]),
        ]]
        styles = [
            ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOX", (0, 0), (-1, -1), 0.6, RULE),
            ("INNERGRID", (0, 0), (-1, -1), 0.35, RULE),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]

        for row_i, f in enumerate(by_cat[cat], start=1):
            data.append([
                Paragraph(f"<b>{f['id']}</b>", s["cell"]),
                chip(f["severity"], s),
                Paragraph(break_path(f"{f['file']}:{f['lines']}"), s["path"]),
                Paragraph(esc(f["title"]), s["cell"]),
            ])
            if row_i % 2 == 0:
                styles.append(("BACKGROUND", (0, row_i), (-1, row_i), PANEL))

        t = Table(data, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle(styles))
        story.append(t)
        story.append(Spacer(1, 0.35 * cm))

    story.append(PageBreak())


def finding_details(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    for f in FINDINGS:
        block: list = []

        header = Table(
            [[Paragraph(f"<b>{f['id']}</b> &nbsp; {esc(f['title'])}", s["cellhead"]), chip(f["severity"], s)]],
            colWidths=[width - 2.1 * cm, 2.1 * cm],
        )
        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), ACCENT),
            ("BACKGROUND", (1, 0), (1, 0), ACCENT),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        block.append(header)
        block.append(Spacer(1, 0.18 * cm))

        block.append(Paragraph(f"<b>Categoria:</b> {esc(f['category'])}", s["small"]))
        block.append(Paragraph(
            f"<b>Local:</b> <font face='Courier' color='#0C4A6E'>{break_path(f['file'])}</font> "
            f"&nbsp;linha(s) <b>{esc(f['lines'])}</b>", s["small"]))
        block.append(Spacer(1, 0.12 * cm))
        block.append(code_block(f["snippet"], s, width))
        block.append(Spacer(1, 0.18 * cm))

        story.append(KeepTogether(block))

        for label, key in (("Por que e explotavel", "why"),
                           ("Condicoes de exploracao", "conditions"),
                           ("Impacto de seguranca", "impact"),
                           ("Remediacao recomendada", "fix")):
            story.append(Paragraph(label, s["h3"]))
            story.append(Paragraph(esc(f[key]), s["body"]))

        story.append(Spacer(1, 0.3 * cm))

    story.append(PageBreak())


def recommendations(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Paragraph("Recomendacoes priorizadas", s["h1"]))
    story.append(Paragraph(
        "Ordenadas por explorabilidade e exposicao, nao apenas por severidade: um achado de "
        "severidade media alcancavel sem autenticacao precede um de mesma severidade que "
        "depende de erro de operacao.", s["body"]))
    story.append(Spacer(1, 0.2 * cm))

    data = [[
        Paragraph("Prio.", s["cellhead"]),
        Paragraph("Acao", s["cellhead"]),
        Paragraph("Achados", s["cellhead"]),
        Paragraph("Justificativa da prioridade", s["cellhead"]),
    ]]
    styles = [
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    for i, (prio, action, refs, why) in enumerate(RECOMMENDATIONS, start=1):
        data.append([
            Paragraph(f"<b>{prio}</b>", s["cell"]),
            Paragraph(esc(action), s["cell"]),
            Paragraph(esc(refs), s["cell"]),
            Paragraph(esc(why), s["cell"]),
        ])
        if i % 2 == 0:
            styles.append(("BACKGROUND", (0, i), (-1, i), PANEL))

    t = Table(data, colWidths=[1.3 * cm, 4.9 * cm, 1.7 * cm, width - 1.3 * cm - 4.9 * cm - 1.7 * cm],
              repeatRows=1)
    t.setStyle(TableStyle(styles))
    story.append(t)

    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("Cobertura da auditoria", s["h2"]))
    story.append(kv_table(COVERAGE, s, width, 7.4 * cm))

    story.append(PageBreak())


def github_issues(story: list, s: dict[str, ParagraphStyle], width: float) -> None:
    story.append(Paragraph("ISSUES PARA O GITHUB", s["h1"]))
    story.append(Paragraph(
        "Texto completo em Markdown, pronto para copiar e colar. Achados com a mesma causa "
        "raiz foram agrupados numa unica issue para nao gerar ruido no rastreador.", s["body"]))
    story.append(Spacer(1, 0.25 * cm))

    for i, issue in enumerate(ISSUES, start=1):
        story.append(Paragraph(f"--- ISSUE {i} ---", s["h2"]))

        meta = kv_table(
            [("Titulo", issue["title"]),
             ("Labels", issue["labels"]),
             ("Achados", issue["findings"])],
            s, width, 2.4 * cm,
        )
        story.append(meta)
        story.append(Spacer(1, 0.2 * cm))

        markdown = f"### Title\n\n{issue['title']}\n\n### Labels\n\n{issue['labels']}\n\n{issue['body'].strip()}\n"
        story.append(code_block(markdown, s, width))

        story.append(Spacer(1, 0.18 * cm))
        story.append(Paragraph(f"--- FIM ISSUE {i} ---", s["h3"]))
        story.append(Spacer(1, 0.45 * cm))


# ---------------------------------------------------------------------------

def main() -> int:
    s = build_styles()
    width = PAGE_W - 2 * MARGIN

    donut = HERE / "_chart-severidade.png"
    bars = HERE / "_chart-categoria.png"
    donut_by_severity(donut)
    bars_by_category(bars)

    doc = Report(str(OUTPUT), title=f"Relatorio de Auditoria de Seguranca - {PROJECT}",
                 author="Auditoria de seguranca", subject="Security audit")

    story: list = []
    cover(story, s, PAGE_W)
    methodology(story, s, width)
    executive_summary(story, s, width, donut, bars)
    strengths_and_weaknesses(story, s, width)
    findings_table(story, s, width)
    finding_details(story, s, width)
    recommendations(story, s, width)
    github_issues(story, s, width)

    doc.build(story)

    for tmp in (donut, bars):
        tmp.unlink(missing_ok=True)

    size_kb = OUTPUT.stat().st_size / 1024
    print(f"PDF gerado: {OUTPUT}  ({size_kb:.0f} KB)")
    print(f"Achados: {len(FINDINGS)}  Issues: {len(ISSUES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
