from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Protocol


@dataclass
class Detection:
    start: int
    end: int
    text: str
    pii_type: str
    detector: str
    confidence: float = 1.0
    action: str = "REDACT"  # REDACT | KEEP
    replacement: Optional[str] = None
    llm_reason: Optional[str] = None
    policy_rule: Optional[str] = None
    meta: dict = field(default_factory=dict)

    def to_audit(self) -> dict:
        return {
            "span_text": self.text,
            "start": self.start,
            "end": self.end,
            "pii_type": self.pii_type,
            "action": self.action,
            "replacement": self.replacement,
            "detectors": [self.detector],
            "confidence": self.confidence,
            "llm_reason": self.llm_reason,
            "policy_rule": self.policy_rule,
        }


class Detector(Protocol):
    name: str

    def detect(self, text: str) -> list[Detection]:
        ...
