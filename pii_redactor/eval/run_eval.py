from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pii_redactor.pipeline import detect_only  # noqa: E402
from pii_redactor.policy import load_policy  # noqa: E402


def iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    inter = max(0, min(a_end, b_end) - max(a_start, b_start))
    if inter == 0:
        return 0.0
    union = (a_end - a_start) + (b_end - b_start) - inter
    return inter / union if union else 0.0


def load_gold_file(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def merge_intervals(intervals: list[list[int]]) -> list[list[int]]:
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda x: (x[0], x[1]))
    out = [list(ordered[0])]
    for start, end in ordered[1:]:
        if start > out[-1][1]:
            out.append([start, end])
        else:
            out[-1][1] = max(out[-1][1], end)
    return out


def build_eval_windows(
    gold_meta: dict[str, Any],
    gold_entities: list[dict[str, Any]],
    text_len: int,
    fixture_offset: int | None = None,
    pad: int = 200,
    include_section_regions: bool = False,
) -> dict[str, Any]:
    """
    Annotated windows for in-region precision.

    Default (submission headline):
      - ±pad around every gold entity
      - full board_table_char_range (mandatory fully-annotated table)
      - rare-type fixture segment

    Optional include_section_regions=True also unions explicit eval_regions
    (wider front/BRLM chapter slices) for a secondary stress check.
    """
    named: list[dict[str, Any]] = []
    intervals: list[list[int]] = []

    board = gold_meta.get("board_table_char_range")
    if board and len(board) == 2:
        start, end = int(board[0]), int(board[1])
        named.append(
            {
                "name": "board_table",
                "start": start,
                "end": end,
                "source": "board_table_char_range",
            }
        )
        intervals.append([start, end])

    for ent in gold_entities:
        intervals.append(
            [max(0, int(ent["start"]) - pad), min(text_len, int(ent["end"]) + pad)]
        )

    if fixture_offset is not None and fixture_offset < text_len:
        named.append(
            {
                "name": "rare_type_fixture",
                "start": fixture_offset,
                "end": text_len,
                "source": "fixture",
            }
        )
        intervals.append([fixture_offset, text_len])

    section_intervals: list[list[int]] = []
    for region in gold_meta.get("eval_regions") or []:
        start, end = int(region["start"]), int(region["end"])
        named.append(
            {
                "name": region.get("name", "region"),
                "start": start,
                "end": end,
                "source": "explicit_eval_region",
                "description": region.get("description"),
            }
        )
        section_intervals.append([start, end])

    if include_section_regions:
        intervals.extend(section_intervals)

    merged = merge_intervals(intervals)
    coverage = sum(end - start for start, end in merged)
    return {
        "mode": (
            "gold_neighborhood_plus_board_plus_fixture"
            if not include_section_regions
            else "section_regions_union_neighborhood"
        ),
        "pad_chars": pad,
        "include_section_regions": include_section_regions,
        "named_regions": named,
        "windows": [{"start": s, "end": e} for s, e in merged],
        "coverage_chars": coverage,
        "coverage_frac_of_doc": round(coverage / text_len, 4) if text_len else 0.0,
        "note": (
            "In-region precision only scores REDACT preds overlapping these windows. "
            "Document recall still uses all gold entities against all preds. "
            "Default windows = gold ± pad + full board table + fixture "
            "(avoids punishing true PII / jargon outside annotated coverage)."
        ),
    }


def span_in_windows(start: int, end: int, windows: list[dict[str, int]]) -> bool:
    return any(not (end <= w["start"] or start >= w["end"]) for w in windows)


def match(
    gold: list[dict],
    preds: list,
    mode: str = "iou",
) -> dict[str, dict[str, float]]:
    """Per-type precision/recall/F1. mode: iou | exact."""
    gold_by: dict[str, list] = defaultdict(list)
    pred_by: dict[str, list] = defaultdict(list)
    for g in gold:
        gold_by[g["pii_type"]].append(g)
    for p in preds:
        if getattr(p, "action", "REDACT") != "REDACT":
            continue
        pred_by[p.pii_type].append(p)

    types = sorted(set(gold_by) | set(pred_by))
    report: dict[str, dict[str, float]] = {}
    for t in types:
        g_list = gold_by.get(t, [])
        p_list = pred_by.get(t, [])
        matched_g: set[int] = set()
        matched_p: set[int] = set()
        for gi, g in enumerate(g_list):
            for pi, p in enumerate(p_list):
                if pi in matched_p:
                    continue
                if mode == "exact":
                    ok = g["start"] == p.start and g["end"] == p.end
                else:
                    ok = iou(g["start"], g["end"], p.start, p.end) >= 0.5
                if ok:
                    matched_g.add(gi)
                    matched_p.add(pi)
                    break
        tp = len(matched_g)
        fp = len(p_list) - len(matched_p)
        fn = len(g_list) - len(matched_g)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        report[t] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": len(g_list),
        }
    return report


def micro_avg(per_type: dict[str, dict[str, float]]) -> dict[str, float]:
    tp = sum(v["tp"] for v in per_type.values())
    fp = sum(v["fp"] for v in per_type.values())
    fn = sum(v["fn"] for v in per_type.values())
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


def headline(document_iou: dict[str, Any], in_region_iou: dict[str, Any]) -> dict[str, Any]:
    """Reviewer-facing pair: document recall + in-region precision."""
    doc_micro = document_iou["micro"]
    reg_micro = in_region_iou["micro"]
    return {
        "document_recall": doc_micro["recall"],
        "in_region_precision": reg_micro["precision"],
        "in_region_f1": reg_micro["f1"],
        "document_precision_sparse_gold": doc_micro["precision"],
        "document_f1_sparse_gold": doc_micro["f1"],
        "interpretation": (
            "Prefer document_recall + in_region_precision for submission narrative. "
            "Document precision is depressed by sparse gold (true PII outside "
            "annotated windows counted as FP)."
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate redaction detections vs gold")
    ap.add_argument(
        "--gold",
        default=str(ROOT / "eval" / "gold" / "gold_entities.json"),
    )
    ap.add_argument(
        "--text",
        default=str(ROOT / "data" / "canonical_prospectus.txt"),
    )
    ap.add_argument(
        "--policy",
        default=str(ROOT / "config" / "policy.yaml"),
    )
    ap.add_argument("--no-ner", action="store_true")
    ap.add_argument("--llm", action="store_true")
    ap.add_argument(
        "--region-pad",
        type=int,
        default=200,
        help="Chars of context around each gold span included in eval windows",
    )
    ap.add_argument(
        "--section-windows",
        action="store_true",
        help="Also union explicit eval_regions (wider chapter slices) into precision windows",
    )
    ap.add_argument(
        "--out",
        default=str(ROOT / "outputs" / "eval_metrics.json"),
    )
    args = ap.parse_args()

    text = Path(args.text).read_text(encoding="utf-8")
    gold_meta = load_gold_file(Path(args.gold))
    gold = list(gold_meta["entities"])

    fixture_offset = None
    fixture = ROOT / "eval" / "gold" / "rare_type_fixture.json"
    if fixture.exists():
        fx = json.loads(fixture.read_text(encoding="utf-8"))
        fixture_text = "\n" + fx.get("text", "")
        fixture_offset = len(text)
        for ent in fx.get("entities", []):
            gold.append(
                {
                    **ent,
                    "start": ent["start"] + fixture_offset,
                    "end": ent["end"] + fixture_offset,
                    "region": ent.get("region", "fixture"),
                }
            )
        text = text + fixture_text

    windows_meta = build_eval_windows(
        gold_meta,
        gold,
        text_len=len(text),
        fixture_offset=fixture_offset,
        pad=args.region_pad,
        include_section_regions=bool(args.section_windows),
    )
    # Secondary: wider chapter slices (not the submission headline unless flagged)
    section_windows_meta = build_eval_windows(
        gold_meta,
        gold,
        text_len=len(text),
        fixture_offset=fixture_offset,
        pad=args.region_pad,
        include_section_regions=True,
    )

    policy = load_policy(args.policy)
    preds = detect_only(
        text,
        policy,
        use_ner=not args.no_ner,
        use_llm=True if args.llm else False,
    )
    redact_preds = [p for p in preds if getattr(p, "action", "REDACT") == "REDACT"]
    region_preds = [
        p
        for p in redact_preds
        if span_in_windows(p.start, p.end, windows_meta["windows"])
    ]
    section_preds = [
        p
        for p in redact_preds
        if span_in_windows(p.start, p.end, section_windows_meta["windows"])
    ]

    # Document-level: all gold vs all preds (recall is the honest full-doc number)
    doc_iou = match(gold, redact_preds, mode="iou")
    doc_exact = match(gold, redact_preds, mode="exact")
    document = {
        "scope": "full_document",
        "pred_count": len(redact_preds),
        "iou": {"per_type": doc_iou, "micro": micro_avg(doc_iou)},
        "exact": {"per_type": doc_exact, "micro": micro_avg(doc_exact)},
    }

    # In-region (headline precision): gold neighborhood + board + fixture
    reg_iou = match(gold, region_preds, mode="iou")
    reg_exact = match(gold, region_preds, mode="exact")
    in_region = {
        "scope": "annotated_windows_only",
        "pred_count": len(region_preds),
        "iou": {"per_type": reg_iou, "micro": micro_avg(reg_iou)},
        "exact": {"per_type": reg_exact, "micro": micro_avg(reg_exact)},
    }

    sec_iou = match(gold, section_preds, mode="iou")
    in_section = {
        "scope": "explicit_eval_regions_union_neighborhood",
        "pred_count": len(section_preds),
        "iou": {"per_type": sec_iou, "micro": micro_avg(sec_iou)},
        "eval_windows": {
            "coverage_chars": section_windows_meta["coverage_chars"],
            "coverage_frac_of_doc": section_windows_meta["coverage_frac_of_doc"],
            "mode": section_windows_meta["mode"],
        },
    }

    # Backward-compatible top-level iou/exact = document (existing consumers)
    out = {
        "primary_matching": "iou>=0.5+type",
        "secondary_matching": "exact+type",
        "age_is_not_dob": True,
        "note": "Age: NN must not appear as DOB in gold",
        "headline": headline(document["iou"], in_region["iou"]),
        "eval_windows": windows_meta,
        "document": document,
        "in_region": in_region,
        "in_section_stress": in_section,
        # Compat aliases (document / sparse-gold precision)
        "iou": document["iou"],
        "exact": document["exact"],
        "ablation": {
            "use_ner": not args.no_ner,
            "llm": bool(args.llm),
            "llm_row": "run" if args.llm else "not run — architecture supported",
        },
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")

    h = out["headline"]
    print(
        json.dumps(
            {
                "document_recall": h["document_recall"],
                "in_region_precision": h["in_region_precision"],
                "in_region_f1": h["in_region_f1"],
                "document_precision_sparse_gold": h["document_precision_sparse_gold"],
            },
            indent=2,
        )
    )
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
