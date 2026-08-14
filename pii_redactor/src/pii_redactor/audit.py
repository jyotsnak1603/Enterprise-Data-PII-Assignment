from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .detectors.base import Detection


def write_audit(
    path: str | Path,
    header: dict[str, Any],
    detections: Iterable[Detection],
) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"record_type": "run_header", **header}, ensure_ascii=False))
        f.write("\n")
        for d in detections:
            row = d.to_audit()
            row["record_type"] = "detection"
            f.write(json.dumps(row, ensure_ascii=False))
            f.write("\n")
