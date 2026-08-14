from __future__ import annotations

from .detectors.base import Detection


def apply_redactions(text: str, detections: list[Detection]) -> str:
    """
    Apply REDACT replacements offset-safely by rebuilding from slices.
    Processes spans in order of start; skips KEEP and overlapping leftovers.
    """
    redacts = [
        d
        for d in detections
        if d.action == "REDACT" and d.replacement is not None and d.start < d.end
    ]
    redacts.sort(key=lambda d: (d.start, d.end))

    pieces: list[str] = []
    cursor = 0
    last_end = -1
    for d in redacts:
        if d.start < last_end:
            # Overlap with previous accepted span — skip
            continue
        if d.start < cursor:
            continue
        pieces.append(text[cursor : d.start])
        pieces.append(d.replacement)
        cursor = d.end
        last_end = d.end
    pieces.append(text[cursor:])
    return "".join(pieces)
