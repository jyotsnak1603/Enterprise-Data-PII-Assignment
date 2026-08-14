from __future__ import annotations

import json
import os
from typing import Any

from .base import Detection


class LlmSecondPass:
    """
    Pass C: narrow second opinion on ambiguous PERSON/ORG spans only.

    Default: disabled (llm.enabled: false). Architecture is wired so enabling
    is a one-line config flip when an API key is available.
    """

    name = "llm_second_pass"

    def __init__(self, policy: dict[str, Any]):
        llm = policy.get("llm") or {}
        self.enabled = bool(llm.get("enabled", False))
        self.provider = llm.get("provider", "openai")
        self.model = llm.get("model", "gpt-4o-mini")
        self.only_labels = set(llm.get("only_labels") or ["PERSON", "ORG"])
        self.max_spans = int(llm.get("max_spans", 100))
        self.confidence_threshold = float(llm.get("confidence_threshold", 0.75))

    def refine(self, text: str, detections: list[Detection]) -> list[Detection]:
        if not self.enabled:
            return detections

        candidates = [
            d
            for d in detections
            if d.pii_type in self.only_labels
            and d.action == "REDACT"
            and (
                d.confidence < self.confidence_threshold
                or self._looks_ambiguous(d, text)
            )
        ][: self.max_spans]

        if not candidates:
            return detections

        # Fail-open if no key / client unavailable
        try:
            decisions = self._ask(text, candidates)
        except Exception as exc:  # noqa: BLE001
            for d in candidates:
                d.meta["llm_error"] = str(exc)
            return detections

        by_span = {(d.start, d.end): d for d in detections}
        for item in decisions:
            key = (item["start"], item["end"])
            d = by_span.get(key)
            if not d:
                continue
            label = item.get("label", "PERSON")
            reason = item.get("reason")
            d.llm_reason = reason
            d.detector = f"{d.detector}+{self.name}"
            if label == "NOT_PII":
                d.action = "KEEP"
                d.policy_rule = "llm_not_pii"
            elif label in ("PERSON", "ORG"):
                d.pii_type = label
                d.confidence = max(d.confidence, 0.85)
        return detections

    def _looks_ambiguous(self, d: Detection, text: str) -> bool:
        window = text[max(0, d.start - 40) : min(len(text), d.end + 40)].lower()
        cues = ("act", "regulation", "limited", "exchange", "section", "shares")
        return any(c in window for c in cues)

    def _ask(self, text: str, candidates: list[Detection]) -> list[dict]:
        payload = []
        for d in candidates:
            ctx = text[max(0, d.start - 80) : min(len(text), d.end + 80)]
            payload.append(
                {
                    "start": d.start,
                    "end": d.end,
                    "span": d.text,
                    "suggested": d.pii_type,
                    "context": ctx,
                }
            )

        prompt = (
            "For each item, classify the span as PERSON, ORG, or NOT_PII. "
            "Return JSON list of {start,end,label,reason}. "
            "Legal statutes, stock exchanges, and generic market terms are NOT_PII.\n"
            + json.dumps(payload)
        )

        if self.provider == "openai":
            return self._openai(prompt)
        raise RuntimeError(f"Unsupported LLM provider: {self.provider}")

    def _openai(self, prompt: str) -> list[dict]:
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise RuntimeError("OPENAI_API_KEY not set")
        try:
            from urllib import request
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("urllib unavailable") from exc

        body = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {
                        "role": "system",
                        "content": "You label PII spans. Reply with JSON only.",
                    },
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0,
            }
        ).encode()
        req = request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=body,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"]
        # Strip markdown fences if present
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[-1]
            content = content.rsplit("```", 1)[0]
        return json.loads(content)
