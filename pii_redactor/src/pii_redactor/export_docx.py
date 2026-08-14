from __future__ import annotations

from pathlib import Path

from docx import Document


def write_docx(text: str, path: str | Path, title: str = "Redacted Prospectus") -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = Document()
    doc.add_heading(title, level=1)
    # Split into paragraphs on blank lines for readability
    for block in text.split("\n"):
        doc.add_paragraph(block)
    doc.save(str(path))
