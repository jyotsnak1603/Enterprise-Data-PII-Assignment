from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import write_audit
from .detectors.llm_second_pass import LlmSecondPass
from .detectors.ner_detector import SpacyNerDetector
from .detectors.regex_detectors import RegexDetector
from .export_docx import write_docx
from .ingest import ingest
from .policy import load_policy, policy_hash
from .redact import apply_redactions
from .resolve import resolve_detections
from .synthetic import SyntheticMapper


@dataclass
class PipelineResult:
    redacted_text: str
    detections_count: int
    redacted_count: int
    output_docx: str
    audit_path: str


def run_pipeline(
    input_path: str | Path,
    policy_path: str | Path,
    output_docx: str | Path,
    audit_path: str | Path,
    use_ner: bool = True,
    use_llm: bool | None = None,
) -> PipelineResult:
    policy = load_policy(policy_path)
    enabled = policy.get("pii_types") or {}
    doc = ingest(input_path)
    text = doc.text

    detections = []
    regex = RegexDetector(enabled_types=enabled)
    detections.extend(regex.detect(text))

    if use_ner:
        ner_model = (policy.get("detectors") or {}).get("ner_model", "en_core_web_sm")
        ner = SpacyNerDetector(model_name=ner_model, enabled_types=enabled)
        detections.extend(ner.detect(text))

    llm_policy = dict(policy)
    if use_llm is not None:
        llm_policy.setdefault("llm", {})
        llm_policy["llm"] = {**llm_policy.get("llm", {}), "enabled": use_llm}
    llm = LlmSecondPass(llm_policy)
    detections = llm.refine(text, detections)

    detections = resolve_detections(detections, policy, text)
    mapper = SyntheticMapper(policy)
    detections = mapper.map_many(detections)

    redacted = apply_redactions(text, detections)
    write_docx(redacted, output_docx)
    write_audit(
        audit_path,
        header={
            "source_path": doc.source_path,
            "source_sha256": doc.sha256,
            "source_bytes": doc.bytes,
            "policy_hash": policy_hash(policy),
            "seed": policy.get("seed"),
            "use_ner": use_ner,
            "llm_enabled": bool((llm_policy.get("llm") or {}).get("enabled")),
            "person_key_mode": "full_name_equality",
            "age_is_not_dob": policy.get("age_is_not_dob", True),
        },
        detections=detections,
    )

    redacted_n = sum(1 for d in detections if d.action == "REDACT")
    return PipelineResult(
        redacted_text=redacted,
        detections_count=len(detections),
        redacted_count=redacted_n,
        output_docx=str(output_docx),
        audit_path=str(audit_path),
    )


def detect_only(
    text: str,
    policy: dict[str, Any],
    use_ner: bool = True,
    use_llm: bool | None = None,
):
    """Shared path for eval / ablations — returns final detections on given text."""
    enabled = policy.get("pii_types") or {}
    detections = []
    detections.extend(RegexDetector(enabled_types=enabled).detect(text))
    if use_ner:
        ner_model = (policy.get("detectors") or {}).get("ner_model", "en_core_web_sm")
        detections.extend(
            SpacyNerDetector(model_name=ner_model, enabled_types=enabled).detect(text)
        )
    llm_policy = dict(policy)
    if use_llm is not None:
        llm_policy["llm"] = {**(llm_policy.get("llm") or {}), "enabled": use_llm}
    detections = LlmSecondPass(llm_policy).refine(text, detections)
    detections = resolve_detections(detections, policy, text)
    return SyntheticMapper(policy).map_many(detections)
