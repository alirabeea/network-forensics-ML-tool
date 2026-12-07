"""Render the project's Markdown paper and local experiment plots as a PDF."""

from html import escape
from pathlib import Path
import re

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

INK = colors.HexColor("#18304c")
MUTED = colors.HexColor("#4a6176")


def inline(value):
    escaped = escape(value)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escaped)
    escaped = re.sub(r"`(.+?)`", r'<font name="Courier" size="8.8">\1</font>', escaped)
    return re.sub(r"\[([^\]]+)\]\((https://[^)]+)\)", r'<link href="\2" color="#195d82">\1</link>', escaped)


def page_frame(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#d2dce4"))
    canvas.line(55, 753, 557, 753)
    canvas.line(55, 44, 557, 44)
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica", 8.5)
    canvas.drawString(55, 762, "UNIVERSITY OF MASSACHUSETTS AMHERST")
    canvas.drawRightString(557, 762, "CS 565 COMPUTER SECURITY")
    canvas.drawString(55, 31, "Rabeea and Calapai")
    canvas.drawRightString(557, 31, str(doc.page))
    canvas.restoreState()


def render(source, destination):
    styles = getSampleStyleSheet()
    for spec in (
        ParagraphStyle("PaperTitle", fontName="Helvetica-Bold", fontSize=28, leading=31, textColor=INK, spaceAfter=17),
        ParagraphStyle("Section", fontName="Helvetica-Bold", fontSize=15, leading=18, textColor=INK, spaceBefore=10, spaceAfter=7, keepWithNext=True),
        ParagraphStyle("Body", fontName="Times-Roman", fontSize=10.8, leading=14.4, textColor=colors.HexColor("#172333"), spaceAfter=8.5),
        ParagraphStyle("Caption", fontName="Helvetica", fontSize=9, leading=12, textColor=MUTED, spaceAfter=8),
        ParagraphStyle("Cell", fontName="Helvetica", fontSize=8.4, leading=10.5, textColor=INK),
        ParagraphStyle("CellHead", fontName="Helvetica-Bold", fontSize=8.4, leading=10.5, textColor=colors.white),
    ):
        styles.add(spec)
    story, lines = [], source.read_text(encoding="utf-8").splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        if not line:
            continue
        if line == "<!-- pagebreak -->":
            story.append(PageBreak())
        elif line.startswith("## "):
            story.append(Paragraph(inline(line[3:]), styles["Section"]))
        elif line.startswith("# "):
            story.extend((Spacer(1, 25), Paragraph(inline(line[2:]), styles["PaperTitle"])))
        elif line.startswith("|"):
            rows = [line]
            while index < len(lines) and lines[index].startswith("|"):
                rows.append(lines[index])
                index += 1
            cells = [[item.strip() for item in row.strip().strip("|").split("|")] for row in [rows[0], *rows[2:]]]
            body = [[Paragraph(inline(cell), styles["CellHead" if idx == 0 else "Cell"]) for cell in row] for idx, row in enumerate(cells)]
            weights = {4: [2.2, 0.8, 2.1, 0.8], 5: [1.0, .72, 1.25, 1.51, 2.1], 8: [1.0, 1.65, 1.03, 1, 1, 1, 1, 1],
                       10: [1.9, 1, 1, .95, 1.05, 1, 1.02, 1.02, 1.02, 1.02]}[len(cells[0])]
            if cells[0][0] == "Grouped model, validated default":
                weights = [2.05, 1, 1, 1]
            elif cells[0][0] == "Grouped boosting policy":
                weights = [1.8, 1.0, 1.45, 1.45, 1.2]
            elif cells[0][0] == "Capture" and cells[0][1] == "Extracted flows":
                weights = [1.6, 0.85, 1.1, 1.45]
            elif cells[0][0] == "Independent IoT-23 replay":
                weights = [2.1, 0.8, 1.15, 1.55]
            elif cells[0][0] == "Capture-group development":
                weights = [2.3, 0.8, 0.75, 1.2]
            elif cells[0][0] == "Evaluation" and cells[0][1] == "True positive":
                weights = [2.8, 1, 1, 1, 1]
            table = Table(body, colWidths=[490 * w / sum(weights) for w in weights], repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), INK),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef4f7")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.extend((table, Spacer(1, 9)))
        elif image := re.fullmatch(r"!\[(.+?)\]\((.+?)\)", line):
            caption, path = image.groups()
            maximum_height = 150 if path == "figures/optimization/independent-confusion.png" else 234
            picture = Image(source.parent / path, width=430, height=maximum_height, kind="proportional")
            picture.hAlign = "CENTER"
            story.extend((picture, Paragraph(inline(caption), styles["Caption"])))
        else:
            story.append(Paragraph(inline(line), styles["Body"]))
    destination.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(destination), pagesize=letter, topMargin=54, bottomMargin=50, leftMargin=55,
                            rightMargin=55, title="Machine Learning for Network Traffic Forensic Analysis",
                            author="Ali Rabeea and Mitchell Calapai")
    doc.build(story, onFirstPage=page_frame, onLaterPages=page_frame)


if __name__ == "__main__":
    folder = Path(__file__).resolve().parents[1] / "reports" / "paper"
    render(folder / "PAPER.md", folder / "CS565-Research-Paper.pdf")
