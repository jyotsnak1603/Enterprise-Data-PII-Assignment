from __future__ import annotations

import re
from typing import Any

from .detectors.base import Detection


def normalize_key(text: str) -> str:
    """Casefold + whitespace-squeeze. Used only with full-string equality."""
    return re.sub(r"\s+", " ", text).strip().casefold()


# Default prospectus / market jargon kept even if NER fires (precision gate).
_DEFAULT_ORG_ALLOWLIST = [
    "BSE",
    "NSE",
    "BSE Limited",
    "National Stock Exchange of India Limited",
    "SEBI",
    "Companies Act",
    "Equity Shares",
    "Equity Share",
    "Book Building Process",
    "Red Herring Prospectus",
    "ASBA",
    "UPI",
    "QIB",
    "NII",
    "RII",
    "Bids",
    "Bidders",
    "Board",
    "Company",
    "Prospectus",
    "Registrar",
    "Syndicate",
    "EQUITY",
    "Anchor Investors",
    "Non-Institutional Investors",
    "Promoter Group",
    "Promoter Selling Shareholders",
    "the Promoter Selling Shareholders",
    "the Net Proceeds",
    "the Offer Price",
    "the Equity Shares",
    "the Offer for Sale",
    "the Restated Financial Statements",
    "the Net QIB Portion",
    "the Non-Institutional Portion",
    "the CARE Report",
    "Maharashtra",
    "Statutory Auditors",
    "Designated Intermediaries",
    "Registered Office",
    "Mutual Funds",
    "ASBA Forms",
    "Ind AS",
    "inter alia",
    "ICDR Master Circular",
    "Exchange Board of India",
    "the Registrar of Companies",
    "Proposed Capital Expenditure",
    "Life Insurance Companies and Pension Funds",
    "Mutual Funds, Life Insurance Companies and Pension Funds",
    "the Life Insurance Companies and Pension Funds",
    "IPO Committee",
    "Financial Express",
    "Board of Directors",
    "Registrar of Companies",
    "the Registrar of Companies",
    "Audit Committee",
    "Risk Management Committee",
    "Legal Counsel",
]

_DEFAULT_PERSON_NOISE = [
    "Offer",
    "Bid",
    "Email",
    "Directors",
    "Promoters",
    "Cap Price",
    "Mutual Funds",
    "UPI Bidders",
    "I-Sec",
    "Supa Facility",
    "corrigenda thereto",
    "Waterloo Industrial",
    "Offer Price",
    "Corporate Office",
    "UPI ID",
    "Working Days",
    "Non-Institutional Portion",
    "Monitoring Agency",
    "Group Companies",
    "CareEdge Research",
    "Retail Individual Investors",
    "Village Birdewadi",
    "Bandra Kurla Complex",
    "Bandra East",
    "Bandra East Mumbai",
    "Taluka Khed",
    "Bapat Marg",
    "Lower Parel",
    "Parents Branch",
    "Rajesh Branch",
    "Rohit Branch",
    "Sangeeta Branch",
    "Schedule XIII",
    "Independent Chartered Engineer",
    "Kushal Motors",
    "Deccan Gymkhana Society",
    "KMP/ Key Managerial Personnel",
]


def resolve_detections(
    detections: list[Detection],
    policy: dict[str, Any],
    text: str,
) -> list[Detection]:
    """
    Merge overlaps, apply allowlist / role-title KEEP, respect precedence.

    Precedence (high → low):
      1. Regex structured (email, phone, IP, SSN, CC, DOB, PAN, DIN, CIN)
      2. Allowlist KEEP
      3. LLM KEEP already set on action
      4. NER PERSON/ORG/ADDRESS
      5. Address heuristics (regex ADDRESS)
    """
    company = policy.get("company_policy") or {}
    allowlist = [
        normalize_key(x)
        for x in (company.get("allowlist") or []) + _DEFAULT_ORG_ALLOWLIST
    ]
    role_block = [normalize_key(x) for x in policy.get("role_title_blocklist") or []]
    person_noise = [
        normalize_key(x)
        for x in (policy.get("person_noise_blocklist") or []) + _DEFAULT_PERSON_NOISE
    ]

    # Force-add issuer names as ORG detections if configured
    if company.get("redact_issuer"):
        for name in company.get("issuer_names") or []:
            for m in re.finditer(re.escape(name), text, flags=re.IGNORECASE):
                detections.append(
                    Detection(
                        start=m.start(),
                        end=m.end(),
                        text=m.group(0),
                        pii_type="ORG",
                        detector="policy_issuer",
                        confidence=1.0,
                        policy_rule="redact_issuer",
                    )
                )

    structured = {
        "EMAIL",
        "PHONE",
        "IP_ADDRESS",
        "SSN",
        "CREDIT_CARD",
        "DOB",
        "PAN",
        "DIN",
        "CIN",
    }

    def rank(d: Detection) -> tuple:
        # Higher first
        is_struct = 2 if d.pii_type in structured and d.detector.startswith("regex") else 0
        is_issuer = 1 if d.detector == "policy_issuer" else 0
        # Prefer legal-name ORG / board PERSON regex over long ADDRESS blends
        is_org_legal = (
            1 if d.pii_type == "ORG" and d.detector.startswith("regex") else 0
        )
        is_board_person = (
            1 if d.pii_type == "PERSON" and d.detector.startswith("regex") else 0
        )
        length = d.end - d.start
        conf = d.confidence
        return (is_struct + is_issuer + is_org_legal + is_board_person, length, conf)

    # Apply allowlist / role-title / person-noise keep before merge
    for d in detections:
        key = normalize_key(d.text)
        if d.detector == "policy_issuer":
            continue
        if key in allowlist or any(key == a for a in allowlist):
            d.action = "KEEP"
            d.policy_rule = "allowlist"
        if d.pii_type == "PERSON" and key in role_block:
            d.action = "KEEP"
            d.policy_rule = "role_title_blocklist"
        if d.pii_type == "PERSON" and key in person_noise:
            d.action = "KEEP"
            d.policy_rule = "person_noise_blocklist"
        # ADDRESS: bare place names that slipped through
        if d.pii_type == "ADDRESS" and len(d.text.strip()) < 12 and not any(
            c.isdigit() for c in d.text
        ):
            d.action = "KEEP"
            d.policy_rule = "bare_place_filter"

    # Sort by start, then resolve overlaps greedily by rank
    ordered = sorted(detections, key=lambda d: (d.start, -(d.end - d.start)))
    chosen: list[Detection] = []
    for d in ordered:
        if d.action == "KEEP":
            chosen.append(d)
            continue
        conflict = False
        for c in chosen:
            if c.action == "KEEP":
                continue
            if _overlap(d, c):
                # keep higher rank; drop lower
                if rank(d) > rank(c):
                    c.action = "KEEP"
                    c.policy_rule = c.policy_rule or "overlap_superseded"
                else:
                    conflict = True
                    d.action = "KEEP"
                    d.policy_rule = "overlap_superseded"
                    break
        chosen.append(d)

    # Only REDACT actions proceed to synthetic mapping
    return chosen


def _overlap(a: Detection, b: Detection) -> bool:
    return not (a.end <= b.start or b.end <= a.start)
