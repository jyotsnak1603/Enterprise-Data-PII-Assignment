from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .pipeline import run_pipeline


def _root() -> Path:
    # .../pii_redactor/src/pii_redactor/cli.py → project root = parents[2]
    return Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    root = _root()
    p = argparse.ArgumentParser(
        description="Enterprise PII redaction pipeline (hybrid cascade + audit)."
    )
    p.add_argument(
        "input",
        nargs="?",
        default=str(root / "data" / "canonical_prospectus.txt"),
        help="Input .txt/.pdf/.docx (canonical .txt required for gold metrics)",
    )
    p.add_argument(
        "--policy",
        default=str(root / "config" / "policy.yaml"),
        help="Path to policy.yaml",
    )
    p.add_argument(
        "--output",
        default=str(root / "outputs" / "redacted_prospectus.docx"),
        help="Output DOCX path",
    )
    p.add_argument(
        "--audit",
        default=str(root / "outputs" / "audit.jsonl"),
        help="Audit JSONL path",
    )
    p.add_argument("--no-ner", action="store_true", help="Regex-only ablation")
    p.add_argument(
        "--llm",
        action="store_true",
        help="Force-enable LLM second-pass (overrides policy)",
    )
    p.add_argument(
        "--no-llm",
        action="store_true",
        help="Force-disable LLM second-pass",
    )
    args = p.parse_args(argv)

    use_llm: bool | None
    if args.llm:
        use_llm = True
    elif args.no_llm:
        use_llm = False
    else:
        use_llm = None

    result = run_pipeline(
        input_path=args.input,
        policy_path=args.policy,
        output_docx=args.output,
        audit_path=args.audit,
        use_ner=not args.no_ner,
        use_llm=use_llm,
    )
    print(
        f"Done. detections={result.detections_count} "
        f"redacted={result.redacted_count}\n"
        f"DOCX: {result.output_docx}\n"
        f"Audit: {result.audit_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
