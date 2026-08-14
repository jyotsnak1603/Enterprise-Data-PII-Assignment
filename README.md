# Enterprise Data — PII Redaction Assignment

This folder is the **standalone submission project** for the Scaler AI Labs Enterprise Data assignment.

It is intentionally separate from any personal prep notes.

## Quick start

```bash
cd pii_redactor
py -3 -m venv .venv
.venv\Scripts\activate
py -3 -m pip install -r requirements.txt
py -3 -m spacy download en_core_web_sm
set PYTHONPATH=src
py -3 -m pytest tests -q
py -3 -m pii_redactor.cli
```

See `pii_redactor/README.md` for approach, setup, and evaluation.
