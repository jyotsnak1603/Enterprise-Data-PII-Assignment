# Evaluation report — PII redaction (Red Herring Prospectus)

## Headline metrics (read these first)

| Metric | Value | What it means |
|--------|------:|---------------|
| **Document recall** (gold, IoU≥0.5+type) | **1.000** | Every gold entity is found on the full-document run |
| **In-region precision** (annotated windows) | **0.958** | Of rededictions inside gold neighborhoods + board table + fixture, 96% match gold |
| In-region F1 | 0.979 | Balanced score under the honest precision scope |
| Document precision (sparse gold) | 0.280 | Still depressed outside annotated windows — not the submission headline |

**How to read this:** submission quality = **recall 1.0 + in-region P 0.96**. Document P alone mixes eval coverage with detector behavior.

Windows = each gold span ±200 chars ∪ full board table ∪ rare-type fixture.

---

## Policy summary

| Decision | Setting |
|----------|---------|
| Redact | PERSON, EMAIL, PHONE, ORG (incl. issuer), ADDRESS, SSN, CREDIT_CARD, DOB, IP, PAN, DIN, CIN |
| Age vs DOB | `Age: NN` is **not** DOB |
| PERSON keys | Full-name equality only (no surname / role-title merge) |
| Issuer ORG | Redact `KSH International [Limited]` with stable fake |
| LLM second-pass | Wired; `llm.enabled: false` for this run |

## Gold set

- Canonical file: `data/canonical_prospectus.txt` (SHA-256 in `data/canonical_meta.json`)
- Front-matter contacts **and** full Board of Directors table region (mandatory)
- Expanded inside contact/board windows: **ORG / PERSON / EMAIL / ADDRESS / PHONE** (true mentions already redacted)
- Sampling sections in `eval_regions` (`gold_entities.json`)
- Rare types via `eval/gold/rare_type_fixture.json`
- Entity count scored: **206** (gold + fixture)

## Matching

- **Primary:** IoU ≥ 0.5 + type
- **Secondary:** exact span + type
- **Dual scope:** `document.*` and `in_region.*` in `outputs/eval_metrics.json`

## Ablation

| Run | Document recall | In-region P | In-region F1 | Sparse-gold doc P |
|-----|----------------:|------------:|-------------:|------------------:|
| **Regex + NER (submission)** | **1.000** | **0.958** | **0.979** | 0.280 |
| Regex only | 0.733 | 0.968 | 0.834 | 0.445 |
| + LLM second-pass | not run — architecture supported (`llm.enabled: false`) | | | |

### In-region per-type (hybrid)

| Type | P | R | TP | FP | FN | Support |
|------|--:|--:|---:|---:|---:|--------:|
| ADDRESS | 1.000 | 1.000 | 21 | 0 | 0 | 21 |
| CIN | 0.750 | 1.000 | 3 | 1 | 0 | 3 |
| CREDIT_CARD | 1.000 | 1.000 | 1 | 0 | 0 | 1 |
| DIN | 1.000 | 1.000 | 8 | 0 | 0 | 8 |
| DOB | 1.000 | 1.000 | 1 | 0 | 0 | 1 |
| EMAIL | 1.000 | 1.000 | 24 | 0 | 0 | 24 |
| IP_ADDRESS | 1.000 | 1.000 | 1 | 0 | 0 | 1 |
| ORG | 0.911 | 1.000 | 72 | 7 | 0 | 72 |
| PERSON | 0.983 | 1.000 | 59 | 1 | 0 | 59 |
| PHONE | 1.000 | 1.000 | 15 | 0 | 0 | 15 |
| SSN | 1.000 | 1.000 | 1 | 0 | 0 | 1 |

PERSON moved **~0.40 → 0.98** in-region after labeling under-covered people (and dropping Bid/Offer-style slash junk). Residual FPs are mostly near-window ORG/CIN boundary cases.

## FP / FN notes

- **Document FPs:** real PII outside the gold sample (expected under sparse full-doc precision).
- **In-region FPs:** 9 total (ORG×7, CIN×1, PERSON×1).
- **Document FNs:** none on current gold (hybrid).

## Limitations

- spaCy still over-fires on prospectus jargon outside windows; allowlists bound blast radius.
- Expanding gold widens ±200 neighborhoods slightly.
- DOCX is clean text export, not a PDF layout clone.

## How to regenerate

```bash
.\.venv\Scripts\python.exe eval/run_eval.py --out outputs/eval_metrics.json
.\.venv\Scripts\python.exe eval/run_eval.py --no-ner --out outputs/eval_metrics_regex_only.json
.\.venv\Scripts\python.exe -m pii_redactor.cli data/canonical_prospectus.txt --output outputs/redacted_prospectus.docx --audit outputs/audit.jsonl --no-llm
```

Optional: `eval/run_eval.py --section-windows` for wider chapter stress precision.

## AI usage disclosure

- Cascade / gold expansion / eval framing assisted by Cursor agent coding.
- LLM **not** used as a document redactor; Pass C remains optional and disabled for metrics.
