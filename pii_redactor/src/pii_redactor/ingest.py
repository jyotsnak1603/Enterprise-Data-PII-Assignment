from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path


@dataclass
class IngestResult:
    text: str
    source_path: str
    sha256: str
    bytes: int


def ingest(path: str | Path) -> IngestResult:
    """
    Load text for redaction.

    Canonical gold/metrics path: frozen .txt.
    PDF/DOCX supported for generality but must not be used for gold offsets.
    """
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".txt":
        raw = path.read_bytes()
        # Prefer utf-8; fall back latin-1 to avoid crashes on odd extracts
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
    elif suffix == ".pdf":
        text = _from_pdf(path)
        raw = text.encode("utf-8")
    elif suffix in {".docx", ".doc"}:
        text = _from_docx(path)
        raw = text.encode("utf-8")
    else:
        raise ValueError(f"Unsupported input type: {suffix}")

    digest = hashlib.sha256(raw if suffix == ".txt" else text.encode("utf-8")).hexdigest()
    return IngestResult(
        text=text,
        source_path=str(path.resolve()),
        sha256=digest,
        bytes=len(raw if suffix == ".txt" else text.encode("utf-8")),
    )


def _from_pdf(path: Path) -> str:
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    parts = []
    for page in reader.pages:
        parts.append(page.extract_text() or "")
    return "\n".join(parts)


def _from_docx(path: Path) -> str:
    from docx import Document

    doc = Document(str(path))
    return "\n".join(p.text for p in doc.paragraphs)
