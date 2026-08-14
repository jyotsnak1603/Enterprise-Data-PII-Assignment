from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_policy(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    data.setdefault("pii_types", {})
    data.setdefault("llm", {"enabled": False})
    data.setdefault("company_policy", {})
    data.setdefault("synthetic", {})
    data.setdefault("role_title_blocklist", [])
    data.setdefault("age_is_not_dob", True)
    return data


def policy_hash(policy: dict[str, Any]) -> str:
    import hashlib
    import json

    blob = json.dumps(policy, sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()[:16]
