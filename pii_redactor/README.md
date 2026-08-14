# pii_redactor

Implementation package for my PII redaction submission. The main write-up (approach, recall/precision, tradeoffs, how to run) is in the **repo root `README.md`**.

Quick run from this folder:

```bash
py -3 -m pip install -r requirements.txt
py -3 -m spacy download en_core_web_sm
set PYTHONPATH=src
py -3 -m pii_redactor.cli
py -3 eval/run_eval.py
```
