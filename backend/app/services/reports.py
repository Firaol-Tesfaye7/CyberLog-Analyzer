"""CSV, TXT and PDF from one list of sections: (title, column names, rows)."""
import csv
import io
from xml.sax.saxutils import escape


def _clean(value):
    text = "" if value is None else str(value)
    return "".join(c if c.isprintable() else " " for c in text)


def _cell(value):
    """Log text is attacker controlled: stop spreadsheets reading it as a formula."""
    text = _clean(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def to_csv(sections):
    out = io.StringIO()
    writer = csv.writer(out)
    for title, columns, rows in sections:
        writer.writerow([title])
        writer.writerow(columns)
        writer.writerows([_cell(v) for v in row] for row in rows)
        writer.writerow([])
    return out.getvalue().encode("utf-8-sig")


def to_txt(sections):
    lines = []
    for title, columns, rows in sections:
        lines += [title.upper(), " | ".join(columns)]
        lines += [" | ".join(_clean(v) for v in row) for row in rows] or ["(none)"]
        lines.append("")
    return "\n".join(lines).encode()


def to_pdf(sections):
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate

    out = io.BytesIO()
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(out, pagesize=landscape(A4), title="CyberLog Analyzer report")
    story = [Paragraph("CyberLog Analyzer report", styles["Title"])]
    for title, columns, rows in sections:
        story.append(Paragraph(escape(title), styles["Heading2"]))
        if not rows:
            story.append(Paragraph("None.", styles["Normal"]))
            continue
        cells = [[Paragraph(escape(_clean(v)[:500]), styles["BodyText"]) for v in row]
                 for row in [columns, *rows]]
        width = document.width / len(columns)
        story.append(LongTable(cells, colWidths=[width] * len(columns), repeatRows=1,
                               style=[("GRID", (0, 0), (-1, -1), 0.25, "grey"),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    document.build(story)
    return out.getvalue()


FORMATS = {"csv": (to_csv, "text/csv"), "txt": (to_txt, "text/plain"), "pdf": (to_pdf, "application/pdf")}
