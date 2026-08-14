# PII Redaction Tool

I built this for the Scaler AI Labs Enterprise Data assignment. The job was to find PII in a Red Herring Prospectus, replace each hit with a **stable fake**, and write a redacted `.docx` — with enough structure that I could measure quality and extend the tool later.

## How I approached it

I did **not** put the whole document through an LLM. I used a small hybrid cascade:

1. **Regex** for structured things — email, India-style phones, IP, SSN, credit card (with Luhn), keyword-gated DOB, plus India extras (PAN / DIN / CIN) and PIN-style addresses.
2. **spaCy NER** (`en_core_web_sm`) for PERSON / ORG / location-like spans that regex will miss.
3. **Policy** in `pii_redactor/config/policy.yaml` — what to redact, exchange/jargon allowlists, issuer ORG forced redaction.
4. **Optional LLM second pass** on ambiguous PERSON/ORG only — wired in code, but **`llm.enabled: false`** for this submission so results stay reproducible.

Same real string → same fake (seeded). For people I only key on the **full name** after normalizing case/spaces — I do **not** merge on surname alone or on titles like “Managing Director”. I also treat **`Age: NN` as not DOB**; offer/listing dates should not get wiped just because a number looks date-like.

Code lives under `pii_redactor/src/pii_redactor/`. Every decision can go to `outputs/audit.jsonl`.

## Recall & precision (what I actually measured)

I annotated gold against a **frozen** extract: `pii_redactor/data/canonical_prospectus.txt` (front-matter contacts + the full Board of Directors table, plus a tiny fixture for rare types like SSN/CC/IP/DOB). Primary match rule: **IoU ≥ 0.5 and same type**.

On that gold:

- **Document recall = 1.0** — I caught every labeled span of each type I scored.
- **In-region precision ≈ 0.96** — I only score precision inside annotated windows (gold ±200 chars ∪ board table ∪ fixture). That is intentional: the prospectus has many real emails/phones/names outside my gold sample, and counting those as “false positives” would make document-level precision look fake-bad.

I am explicit about non-PII I try **not** to redact: Bid/Offer schedule text, role titles, exchange jargon (BSE/NSE/SEBI-style terms on the allowlist), bare place names like “India” alone, and random financial digit runs that are not phones. Order/ticket-style IDs are **not** treated as PII here unless they match a real detector (e.g. a phone or CIN pattern).

Tradeoffs I still own: spaCy’s small English model is noisy on prospectus language (ORG/PERSON especially), so I lean on allowlists and filters. The DOCX is a clean text rebuild, not a pixel clone of the PDF layout. Details and ablations: `pii_redactor/outputs/eval_report.md`.

## Code shape & adding a new PII type

Layout is boring on purpose: `detectors/` → `resolve.py` → `synthetic.py` → `redact.py` → DOCX/audit. To add a type I would:

1. Add a detector (or regex) and turn the flag on in `policy.yaml`
2. Teach `synthetic.py` how to invent a stable fake
3. Add a test + a gold/fixture example, then re-run `eval/run_eval.py`

## Run it

```bash
cd pii_redactor
py -3 -m venv .venv
.venv\Scripts\activate
py -3 -m pip install -r requirements.txt
py -3 -m spacy download en_core_web_sm
set PYTHONPATH=src
py -3 -m pytest tests -q
py -3 -m pii_redactor.cli
py -3 eval/run_eval.py
```

Main deliverable already in the repo: `pii_redactor/outputs/redacted_prospectus.docx`.
