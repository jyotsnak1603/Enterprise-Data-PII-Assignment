from __future__ import annotations

import re

from .base import Detection

# spaCy label → our PII type
_LABEL_MAP = {
    "PERSON": "PERSON",
    "PER": "PERSON",
    "ORG": "ORG",
    "GPE": "ADDRESS",
    "LOC": "ADDRESS",
    "FAC": "ADDRESS",
}

_CORP_SUFFIX_RE = re.compile(
    r"\b("
    r"Limited|Ltd\.?|LLP|Inc\.?|Pvt\.?|Private|Bank|Trust|Fund|Funds|"
    r"Securities|Capital|Holdings|Corporation|Corp\.?|Company|Co\.|"
    r"Industries|Industrial|Partners|Associates|Ventures"
    r")\b",
    re.IGNORECASE,
)

_ADDRESS_SIGNAL_RE = re.compile(
    r"\b("
    r"road|rd\.?|lane|street|st\.?|flat|floor|tower|society|apartment|"
    r"nagar|colony|village|taluka|pin|pincode|plot|sector|phase|"
    r"bungalow|bunglow|house|building|complex|centre|center"
    r")\b|(?:\d{3}\s?\d{3})",
    re.IGNORECASE,
)

_BARE_PLACE_RE = re.compile(
    r"^(?:the\s+)?("
    r"india|republic of india|united states(?: of america)?|u\.?s\.?a?\.?|"
    r"mumbai|pune|delhi|chennai|bengaluru|bangalore|hyderabad|kolkata|"
    r"maharashtra|gujarat|karnataka|tamil nadu|madhya pradesh|"
    r"sweden|china|singapore|uk|us|mt|roc|n\.?a\.?|"
    r"ahmednagar|ahilyanagar|chakan|supa|baner|hindi"
    r")$",
    re.IGNORECASE,
)

# If any token matches, span is prospectus jargon not a person name.
_PERSON_TOKEN_NOISE = frozenset(
    {
        "offer",
        "price",
        "office",
        "investors",
        "portion",
        "agency",
        "companies",
        "company",
        "research",
        "days",
        "id",
        "corporate",
        "retail",
        "individual",
        "monitoring",
        "group",
        "working",
        "upi",
        "bid",
        "bids",
        "bidder",
        "bidders",
        "shares",
        "equity",
        "prospectus",
        "registrar",
        "syndicate",
        "anchor",
        "qib",
        "nii",
        "rii",
        "asba",
        "sebi",
        "board",
        "directors",
        "promoters",
        "promoter",
        "shareholders",
        "shareholder",
        "facility",
        "industrial",
        "corrigenda",
        "thereto",
        "careedge",
        "non-institutional",
        "acknowledgement",
        "acknowledgment",
        "slip",
        "form",
        "forms",
        "draft",
        "red",
        "herring",
        "indian",
        "rupees",
        "total",
        "unit",
        "village",
        "taluka",
        "bandra",
        "complex",
        "marg",
        "parel",
        "branch",
        "schedule",
        "chartered",
        "engineer",
        "managerial",
        "personnel",
        "kmp",
        "motors",
        "society",
        "telephone",
        "period",
        "opens",
        "closes",
        "sale",
        "auditors",
        "counsel",
        "committee",
        "ceo",
        "cfo",
        "brlms",
        "restated",
        "statements",
        "legal",
    }
)


class SpacyNerDetector:
    """Pass B: spaCy NER for PERSON / ORG / location-like entities."""

    name = "spacy_ner"

    def __init__(
        self,
        model_name: str = "en_core_web_sm",
        enabled_types: dict[str, bool] | None = None,
    ):
        self.model_name = model_name
        self.enabled = enabled_types or {}
        self._nlp = None

    def _load(self):
        if self._nlp is not None:
            return
        import spacy

        try:
            self._nlp = spacy.load(self.model_name)
        except OSError as exc:
            raise RuntimeError(
                f"spaCy model '{self.model_name}' not found. "
                f"Run: python -m spacy download {self.model_name}"
            ) from exc

    def detect(self, text: str) -> list[Detection]:
        self._load()
        assert self._nlp is not None
        # Limit very large docs via pipe chunks for memory safety
        doc = self._nlp(text if len(text) < 900_000 else text[:900_000])
        hits: list[Detection] = []
        for ent in doc.ents:
            pii_type = _LABEL_MAP.get(ent.label_)
            if not pii_type:
                continue
            if not self.enabled.get(pii_type, True):
                continue
            span = ent.text.strip()
            if len(span) < 2:
                continue
            # Person names often mis-tagged as ORG in prospectus tables
            if pii_type == "ORG" and self._looks_like_person_name(span):
                pii_type = "PERSON"
            if not self._accept(pii_type, span, ent.label_):
                continue
            hits.append(
                Detection(
                    start=ent.start_char,
                    end=ent.end_char,
                    text=ent.text,
                    pii_type=pii_type,
                    detector=self.name,
                    confidence=float(getattr(ent, "_.prob", 0.7) or 0.7),
                )
            )
        return hits

    def _looks_like_person_name(self, span: str) -> bool:
        cleaned = re.sub(r"\s+", " ", span).strip()
        if _CORP_SUFFIX_RE.search(cleaned):
            return False
        tokens = [t for t in cleaned.split() if t]
        if not (2 <= len(tokens) <= 4):
            return False
        for t in tokens:
            if not re.fullmatch(r"[A-Z][a-zA-Z.\-]+", t):
                return False
        return True

    def _accept(self, pii_type: str, span: str, label: str) -> bool:
        if pii_type == "ADDRESS":
            return self._accept_address(span, label)
        if pii_type == "PERSON":
            return self._accept_person(span)
        if pii_type == "ORG":
            return self._accept_org(span)
        return True

    def _accept_address(self, span: str, label: str) -> bool:
        cleaned = re.sub(r"\s+", " ", span).strip()
        if _BARE_PLACE_RE.match(cleaned):
            return False
        # Bare GPE/LOC without street/PIN signals are not mailing addresses
        if label in ("GPE", "LOC") and not _ADDRESS_SIGNAL_RE.search(cleaned):
            if len(cleaned) < 24 or "," not in cleaned:
                return False
        if label == "FAC" and not _ADDRESS_SIGNAL_RE.search(cleaned):
            if len(cleaned) < 20:
                return False
        # Reject prospectus date/form phrases mis-tagged as LOC
        low = cleaned.casefold()
        if any(
            x in low
            for x in (
                "bid/offer",
                "cap price",
                "application form",
                "offer documents",
                "offer period",
            )
        ):
            return False
        return True

    def _accept_person(self, span: str) -> bool:
        cleaned = re.sub(r"\s+", " ", span).strip()
        tokens = [t for t in re.split(r"[\s/]+", cleaned) if t]
        # Single-token NER PERSON is almost always prospectus jargon ("Offer")
        if len(tokens) < 2:
            return False
        if any(t.casefold().strip(".,") in _PERSON_TOKEN_NOISE for t in tokens):
            return False
        # Reject org-like spans mislabeled as PERSON
        if _CORP_SUFFIX_RE.search(cleaned) and re.search(
            r"\b(Limited|Ltd|Private|Pvt|Bank|LLP)\b", cleaned, re.I
        ):
            return False
        # Must look like a name: mostly letters
        letters = sum(c.isalpha() for c in cleaned)
        if letters < 5 or letters / max(len(cleaned), 1) < 0.55:
            return False
        return True

    def _accept_org(self, span: str) -> bool:
        cleaned = re.sub(r"\s+", " ", span).strip()
        tokens = [t for t in re.split(r"\s+", cleaned) if t]
        # Single-token ORG without corporate cue → jargon ("Bids", "Board")
        if len(tokens) == 1 and not _CORP_SUFFIX_RE.search(cleaned):
            return False
        # Prospectus phrases: "the Net Proceeds", "Anchor Investors"
        low = cleaned.casefold()
        if low.startswith("the ") and not _CORP_SUFFIX_RE.search(cleaned):
            return False
        jargon_tails = (
            "investors",
            "bidders",
            "portion",
            "proceeds",
            "price",
            "shares",
            "prospectus",
            "offer for sale",
            "statements",
            "report",
            "group",
            "syndicate",
            "registrar",
            "board",
            "company",
            "promoters",
            "shareholders",
            "auditors",
            "intermediaries",
            "forms",
            "office",
            "circular",
        )
        if not _CORP_SUFFIX_RE.search(cleaned) and any(
            low.endswith(t) or low == t for t in jargon_tails
        ):
            return False
        # Latin / accounting noise
        if low in {"inter alia", "ind as", "asba forms", "mutual funds"}:
            return False
        if "board of india" in low and "securities" not in low:
            return False
        if low in {"board of directors", "registrar of companies", "audit committee"}:
            return False
        # Clear prospectus schedule / role fragments mis-tagged as ORG
        if re.search(
            r"(?i)bid/?offer\s+closes|company\s*secretary|non-executive|"
            r"sebi\s+registration|registered office$|"
            r"business centre|tower\s+\d",
            cleaned,
        ):
            return False
        if "/" in cleaned and not _CORP_SUFFIX_RE.search(cleaned):
            return False
        # States / places mis-tagged as ORG
        if _BARE_PLACE_RE.match(cleaned):
            return False
        return True
