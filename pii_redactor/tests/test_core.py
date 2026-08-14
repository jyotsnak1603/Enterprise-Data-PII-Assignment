"""Unit tests for regex, synthetic keys, and overlap resolve."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pii_redactor.detectors.base import Detection
from pii_redactor.detectors.regex_detectors import RegexDetector
from pii_redactor.redact import apply_redactions
from pii_redactor.resolve import normalize_key, resolve_detections
from pii_redactor.synthetic import SyntheticMapper


def test_email_and_phone():
    text = "Contact Email: cs.connect@kshinternational.com Telephone: +91 20 45053237"
    hits = RegexDetector().detect(text)
    types = {h.pii_type for h in hits}
    assert "EMAIL" in types
    assert "PHONE" in types


def test_age_is_not_dob():
    text = "Name: Rohit Kushal Hegde Age: 45 years. DOB: not here."
    hits = RegexDetector().detect(text)
    assert all(h.pii_type != "DOB" for h in hits)


def test_dob_keyword_gated():
    text = "Date of birth: 12/03/1978 and filing date 10/12/2025"
    hits = RegexDetector().detect(text)
    dobs = [h for h in hits if h.pii_type == "DOB"]
    assert len(dobs) == 1
    assert "12/03/1978" in dobs[0].text


def test_luhn_rejects_garbage():
    text = "card 1234 5678 9012 3456 is invalid"
    hits = RegexDetector().detect(text)
    assert not any(h.pii_type == "CREDIT_CARD" for h in hits)


def test_person_keys_full_name_only_no_surname_merge():
    policy = {
        "seed": 7,
        "synthetic": {"person_key_mode": "full_name_equality", "email_domain": "example.com"},
    }
    mapper = SyntheticMapper(policy)
    a = Detection(0, 20, "Kushal Subbayya Hegde", "PERSON", "test")
    b = Detection(21, 39, "Rohit Kushal Hegde", "PERSON", "test")
    c = Detection(40, 60, "Kushal Subbayya Hegde", "PERSON", "test")
    mapped = mapper.map_many([a, b, c])
    assert mapped[0].replacement == mapped[2].replacement
    assert mapped[0].replacement != mapped[1].replacement


def test_normalize_key_whitespace():
    assert normalize_key("Sarthak  Malvadkar") == normalize_key("sarthak malvadkar")


def test_role_title_not_redacted_as_person():
    policy = {
        "company_policy": {"allowlist": [], "redact_issuer": False, "issuer_names": []},
        "role_title_blocklist": ["Managing Director"],
        "pii_types": {},
    }
    text = "the Managing Director said hello"
    d = Detection(4, 21, "Managing Director", "PERSON", "spacy_ner")
    out = resolve_detections([d], policy, text)
    assert out[0].action == "KEEP"
    assert out[0].policy_rule == "role_title_blocklist"


def test_apply_redactions_offset_safe():
    text = "Hello Rashi Patil and bye"
    d = Detection(6, 17, "Rashi Patil", "PERSON", "test", replacement="John Doe")
    assert apply_redactions(text, [d]) == "Hello John Doe and bye"


def test_ssn_and_ip():
    text = "SSN 123-45-6789 from host 192.168.1.10"
    hits = RegexDetector().detect(text)
    types = {h.pii_type for h in hits}
    assert "SSN" in types
    assert "IP_ADDRESS" in types


def test_eval_windows_cover_board_and_fixture():
    """In-region windows must include full board table + fixture, not only pads."""
    import json
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "eval"))
    from run_eval import build_eval_windows, span_in_windows  # type: ignore

    meta = json.loads((root / "eval" / "gold" / "gold_entities.json").read_text(encoding="utf-8"))
    ents = list(meta["entities"])
    board = meta["board_table_char_range"]
    fixture_offset = 400_000
    text_len = fixture_offset + 200
    wins = build_eval_windows(
        meta, ents, text_len=text_len, fixture_offset=fixture_offset, pad=50
    )
    assert span_in_windows(board[0] + 10, board[0] + 20, wins["windows"])
    assert span_in_windows(fixture_offset + 1, fixture_offset + 5, wins["windows"])
    # Mid-board cell far from a padded entity edge still inside mandatory board window
    assert any(w["start"] <= board[0] and w["end"] >= board[1] for w in wins["windows"])


def test_phone_rejects_multiline_digit_noise():
    text = "figures\n189\n178\n168\n161\nend"
    hits = RegexDetector().detect(text)
    assert not any(h.pii_type == "PHONE" for h in hits)


def test_phone_keeps_india_formatted():
    text = "Tel: + 91 20 45053237 and mobile +91 81081 14949 and landline 022-68052182"
    phones = [h.text for h in RegexDetector().detect(text) if h.pii_type == "PHONE"]
    assert any("45053237" in p for p in phones)
    assert any("81081" in p for p in phones)
    assert any("68052182" in p for p in phones)


def test_din_after_director_line():
    text = "Rohit Kushal Hegde\nJoint Managing Director\n00134926\nPushpakamal Apartment"
    dins = [h for h in RegexDetector().detect(text) if h.pii_type == "DIN"]
    assert any(h.text == "00134926" for h in dins)


def test_address_spaced_pin():
    text = (
        "12 Buena Monte, NCL co-operative housing society, Panchvati, "
        "Pashan, Pune – 411 008, Maharashtra, India"
    )
    addrs = [h for h in RegexDetector().detect(text) if h.pii_type == "ADDRESS"]
    assert addrs
    assert any("411" in h.text for h in addrs)


def test_org_legal_name_regex():
    text = "Book Running Lead Manager ICICI Securities Limited and Nuvama Wealth Management Limited"
    orgs = [h.text for h in RegexDetector().detect(text) if h.pii_type == "ORG"]
    assert "ICICI Securities Limited" in orgs
    assert "Nuvama Wealth Management Limited" in orgs


def test_address_does_not_swallow_org_name():
    text = (
        "ICICI Securities Limited ICICI Venture House Appasaheb Marathe Marg "
        "Prabhadevi, Mumbai – 400025"
    )
    hits = RegexDetector().detect(text)
    addrs = [h for h in hits if h.pii_type == "ADDRESS"]
    assert not any(h.text.startswith("ICICI Securities Limited") for h in addrs)
    assert any(h.pii_type == "ORG" and "ICICI Securities Limited" in h.text for h in hits)


def test_person_contact_secretary():
    text = "Maharashtra, India\nSarthak Malvadkar Company Secretary and Compliance Officer"
    people = [h.text for h in RegexDetector().detect(text) if h.pii_type == "PERSON"]
    assert "Sarthak Malvadkar" in people


def test_org_family_trust_regex():
    text = "Promoters include Annapurna Family Trust and Makalu Family Trust."
    orgs = [h.text for h in RegexDetector().detect(text) if h.pii_type == "ORG"]
    assert "Annapurna Family Trust" in orgs
    assert "Makalu Family Trust" in orgs


def test_org_legal_not_glued_to_sebi_reg():
    text = "SEBI Registration Number: INM000013004\nICICI Securities Limited\nICICI Venture House"
    orgs = [h for h in RegexDetector().detect(text) if h.pii_type == "ORG"]
    assert any(h.text == "ICICI Securities Limited" for h in orgs)
    assert not any("INM000013004" in h.text for h in orgs)
