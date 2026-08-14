# Enterprise Data Assignment — PII Redaction Tool

Hybrid cascade redaction pipeline for the Scaler AI Labs **Enterprise Data** assignment.

**This repo is the submission project.** Personal prep materials live separately and are not part of this package.

## Approach (what / why)

| Layer | What | Why |
|-------|------|-----|
| Pass A — Regex | Email, phone (IN-first), IP, SSN, CC (+Luhn), keyword-gated DOB, PAN/DIN/CIN, address heuristics | High-precision structured PII; ablation baseline |
| Pass B — spaCy NER | PERSON / ORG / location-like | Names & companies regex cannot catch |
| Pass C — LLM second-pass | Ambiguous PERSON/ORG only | **Disabled by default** (`llm.enabled: false`); architecture supported |
| Policy (`config/policy.yaml`) | Types on/off, allowlist, issuer redaction, Age≠DOB | Explicit enterprise judgment |
| Synthetic mapper | Seeded fakes; **PERSON key = full-name equality only** | Consistent replacements without surname/title collisions |
| Audit JSONL | Every detection decision | Reproducibility / reviewability |

**Explicit policy:** `Age: NN` is **not** DOB. Role titles are never PERSON identity keys.

## Setup

Use **Python 3.11+** (`py -3` on Windows if `python` points at 2.7).

```bash
cd pii_redactor
py -3 -m venv .venv
.venv\Scripts\activate
py -3 -m pip install -r requirements.txt
py -3 -m spacy download en_core_web_sm
```

## Run redaction

```bash
py -3 -m pii_redactor.cli data/canonical_prospectus.txt --policy config/policy.yaml
```

Or from `src` on `PYTHONPATH`:

```bash
set PYTHONPATH=src
py -3 -m pii_redactor.cli
```

Outputs:
- `outputs/redacted_prospectus.docx`
- `outputs/audit.jsonl`

Ablations:

```bash
py -3 -m pii_redactor.cli --no-ner          # regex-only
py -3 -m pii_redactor.cli --llm             # enable Pass C if OPENAI_API_KEY set
```

## Evaluation

Gold is annotated against the **frozen** `data/canonical_prospectus.txt` (see `data/canonical_meta.json`). It includes the full Board of Directors table region.

```bash
set PYTHONPATH=src
py -3 eval/run_eval.py
py -3 eval/run_eval.py --no-ner
```

Primary match: **IoU ≥ 0.5 + type**. Exact match reported as secondary.

**Report two scopes** (see `outputs/eval_metrics.json` → `headline`):

| Scope | Use for |
|-------|---------|
| **Document recall** | Did we find every gold entity on the full text? |
| **In-region precision** | Of preds inside gold ±200 chars ∪ board table ∪ fixture, how many match gold? |

Document precision alone is **not** the submission headline — sparse gold turns true extra-region PII into FPs. Details: `outputs/eval_report.md`.

## Tests

```bash
set PYTHONPATH=src
py -3 -m pytest tests -q
```

## Project layout

```
pii_redactor/
  config/policy.yaml
  data/canonical_prospectus.txt   # frozen text for gold/metrics
  data/canonical_meta.json
  eval/gold/                      # gold + rare-type fixtures
  eval/run_eval.py
  outputs/                        # redacted DOCX, audit, metrics, eval report
  src/pii_redactor/
  tests/
```

## Extending with a new PII type

1. Add a detector in `detectors/` (or a regex in `regex_detectors.py`).
2. Enable the type in `config/policy.yaml` → `pii_types`.
3. Add a synthetic generator branch in `synthetic.py`.
4. Add unit tests + gold/fixture examples.
5. Re-run `eval/run_eval.py`.

## AI usage disclosure

- Build assist: scaffolding / boilerplate only; detectors and policy are human-specified.
- Runtime LLM second-pass: **off by default**. When enabled, it only classifies ambiguous PERSON/ORG spans and fail-opens if no API key.

## Tradeoffs (short)

- Phone regex may over-fire on long digit runs in financial tables → tune with allow/deny and length gates; documented in eval.
- spaCy `en_core_web_sm` is fast but weaker on Indian names than `lg`/`trf`; upgrade model name in policy if compute allows.
- DOCX is a clean rebuild of redacted text, not a pixel-perfect clone of the PDF layout.
