from __future__ import annotations

import re

from .base import Detection


def _luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if len(nums) < 13 or len(nums) > 19:
        return False
    checksum = 0
    parity = len(nums) % 2
    for i, n in enumerate(nums):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


class RegexDetector:
    """High-precision structured PII detectors (Pass A)."""

    name = "regex"

    # Age patterns — detected only to EXCLUDE from DOB (Age ≠ DOB).
    AGE_RE = re.compile(
        r"\bAge\s*:\s*\d{1,3}\b|\baged\s+\d{1,3}\s+years?\b",
        re.IGNORECASE,
    )

    EMAIL_RE = re.compile(
        r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
    )

    # India-first phones — require +91 / 0-STD / explicit separators.
    # Avoid bare digit runs (share counts, table columns, CIN fragments).
    PHONE_RE = re.compile(
        r"(?<!\d)(?:"
        r"\+\s*91[\s\-]*\(?0?\d{2,5}\)?[\s\-]?\d{3,5}[\s\-]?\d{3,5}"
        r"|0\d{2,4}[\s\-]\d{6,8}"
        r"|91[\s\-]+\(?\d{2,5}\)?[\s\-]?\d{3,5}[\s\-]?\d{3,5}"
        r")(?!\d)"
    )

    IPV4_RE = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    )
    IPV6_RE = re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
        r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"
    )

    SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")

    CC_RE = re.compile(r"\b(?:\d[ \-]*){13,19}\b")

    # DOB: keyword-gated calendar dates only (Age: NN is NOT DOB).
    DOB_KEYWORD_RE = re.compile(
        r"(?:date\s+of\s+birth|d\.?o\.?b\.?|born\s+on|birth\s+date)\s*[:\-]?\s*"
        r"(\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{2,4})",
        re.IGNORECASE,
    )

    PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
    DIN_RE = re.compile(r"\bDIN\s*[:\-]?\s*(\d{8})\b", re.IGNORECASE)
    # Board tables: designation line ending in Director, then bare DIN.
    DIN_AFTER_DIRECTOR_RE = re.compile(
        r"(?im)^[^\n]*\bDirectors?\b[^\n]*\n(\d{8})\b"
    )
    CIN_RE = re.compile(r"\b[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b")

    # Corporate legal names — single-line only (avoid SEBI reg + name blends).
    ORG_LEGAL_RE = re.compile(
        r"\b("
        r"(?:[A-Z][A-Za-z][A-Za-z0-9&.'\-]*(?:[^\S\n]+|&[^\S\n]+)){1,6}"
        r"(?:Limited|Ltd\.?|LLP|Private Limited|Pvt\.?[^\S\n]*Ltd\.?)"
        r")\b"
    )
    # Promoter / estate trusts — common India prospectus ORG form.
    ORG_FAMILY_TRUST_RE = re.compile(
        r"\b("
        r"[A-Z][A-Za-z]+(?:[^\S\n]+[A-Z][A-Za-z]+){0,3}[^\S\n]+Family[^\S\n]+Trust"
        r")\b"
    )
    _ORG_LEAD_STOP = frozenset(
        {
            "formerly",
        "book",
        "running",
        "lead",
        "manager",
        "managers",
        "our",
        "the",
        "and",
        "for",
        "with",
        "registered",
        "corporate",
        "statutory",
        "independent",
        "appointed",
        "named",
        "includes",
        "including",
        "namely",
        "called",
        "see",
        "section",
        "chapter",
        "advisory",
    }
    )

    # Board-table person: Name \n …Director… \n DIN
    PERSON_BEFORE_DIRECTOR_RE = re.compile(
        r"(?m)^([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z.]+){1,3})\n"
        r"[^\n]*\bDirectors?\b[^\n]*\n\d{8}\b"
    )
    # Front-matter contact: "Name Company Secretary/Compliance Officer"
    PERSON_CONTACT_RE = re.compile(
        r"(?m)([A-Z][a-zA-Z]+(?:[^\S\n]+[A-Z][a-zA-Z.]+){1,3})[^\S\n]+"
        r"(?:Company Secretary|Compliance Officer|Chief Financial Officer|"
        r"Contact Person)\b"
    )
    # Name immediately before Email:/Telephone: on contact blocks
    PERSON_BEFORE_EMAIL_TEL_RE = re.compile(
        r"(?m)^([A-Z][a-zA-Z]+(?:[^\S\n]+[A-Z][a-zA-Z.]+){1,3})[^\S\n]*\n"
        r"(?:Email|E-mail|Telephone|Tel\.?)\b",
        re.IGNORECASE,
    )
    # Dual contact persons: "Lokesh Shah/ Soumavo Sarkar" (Title Case only)
    PERSON_SLASH_PAIR_RE = re.compile(
        r"\b("
        r"[A-Z][a-z]+(?:[^\S\n]+[A-Z][a-z]+)?"
        r"[^\S\n]*/[^\S\n]*"
        r"[A-Z][a-z]+(?:[^\S\n]+[A-Z][a-z]+)?"
        r")\b"
    )
    _SLASH_PAIR_BLOCK = frozenset(
        {
            "bid",
            "offer",
            "opens",
            "closes",
            "period",
            "board",
            "auditors",
            "statutory",
            "executive",
            "officer",
            "financial",
            "company",
            "secretary",
            "committee",
            "corporate",
            "social",
            "key",
            "managerial",
            "personnel",
            "companies",
            "roc",
            "sale",
            "legal",
            "counsel",
            "book",
            "running",
            "lead",
            "managers",
            "brlms",
            "ceo",
            "cfo",
            "cs",
            "csr",
            "kmp",
            "risk",
            "management",
        }
    )

    # Address-ish: street/plot starters + city + PIN (spaced OK).
    # Numeric starters are short plot/flat ids (not 8-digit DINs).
    ADDRESS_PIN_RE = re.compile(
        r"(?:"
        r"(?:(?:Plot|Flat|Floor|Tower|Building|Wing|Survey|Village|House|"
        r"Apartment|Bunglow|Bungalow|Society)\b|"
        r"S\.?\s*no\.?|"
        r"(?<!\d)(?:[A-Z]{1,3}[\-])?\d{1,4}(?:\s*/\s*\d{1,4})*(?:\s*,|\s+))"
        r"[^\n]{5,200}?"
        r"\b(?:Pune|Mumbai|Bhopal|Maharashtra|Madhya Pradesh|India|Baner|Chakan)\b"
        r"[^\n]{0,80}?"
        r"(?:[-–—]\s*)?(?:\d{3}\s?\d{3}|\bPIN(?:code)?\s*[:\-]?\s*\d{3}\s?\d{3})"
        r")",
        re.IGNORECASE,
    )

    def __init__(self, enabled_types: dict[str, bool] | None = None):
        self.enabled = enabled_types or {}

    def _on(self, pii_type: str) -> bool:
        return self.enabled.get(pii_type, True)

    def detect(self, text: str) -> list[Detection]:
        out: list[Detection] = []
        out.extend(self._find(text, self.EMAIL_RE, "EMAIL"))
        out.extend(self._phones(text))
        out.extend(self._find(text, self.IPV4_RE, "IP_ADDRESS"))
        out.extend(self._find(text, self.IPV6_RE, "IP_ADDRESS"))
        out.extend(self._find(text, self.SSN_RE, "SSN"))
        out.extend(self._credit_cards(text))
        out.extend(self._dobs(text))
        if self._on("PAN"):
            out.extend(self._find(text, self.PAN_RE, "PAN"))
        if self._on("DIN"):
            out.extend(self._dins(text))
        if self._on("CIN"):
            out.extend(self._find(text, self.CIN_RE, "CIN"))
        if self._on("ORG"):
            out.extend(self._org_legal(text))
            out.extend(self._org_family_trusts(text))
        if self._on("PERSON"):
            out.extend(self._persons_board(text))
        if self._on("ADDRESS"):
            out.extend(self._addresses(text))
        return out

    def _find(self, text: str, pattern: re.Pattern, pii_type: str) -> list[Detection]:
        if not self._on(pii_type):
            return []
        hits = []
        for m in pattern.finditer(text):
            hits.append(
                Detection(
                    start=m.start(),
                    end=m.end(),
                    text=m.group(0),
                    pii_type=pii_type,
                    detector=self.name,
                )
            )
        return hits

    def _phones(self, text: str) -> list[Detection]:
        if not self._on("PHONE"):
            return []
        hits = []
        for m in self.PHONE_RE.finditer(text):
            raw = m.group(0)
            if "\n" in raw or "\r" in raw:
                continue
            digits = re.sub(r"\D", "", raw)
            # +91… → 12 digits; 0-STD landline → 10–12; bare 91… → 12
            if len(digits) < 10 or len(digits) > 13:
                continue
            if re.fullmatch(r"20\d{2}", digits):
                continue
            # Reject all-zero / obviously non-phone numeric blocks
            if digits == "0" * len(digits):
                continue
            # National number (strip country / trunk): last 10 should look phone-like
            national = digits[-10:]
            if not re.fullmatch(r"[6-9]\d{9}", national) and not re.fullmatch(
                r"[2-8]\d{9}", national
            ):
                # Allow STD landlines like 2240094400 (starts with area code 22)
                if not re.fullmatch(r"\d{10}", national):
                    continue
            hits.append(
                Detection(
                    start=m.start(),
                    end=m.end(),
                    text=raw,
                    pii_type="PHONE",
                    detector=self.name,
                    confidence=0.9,
                )
            )
        return hits

    def _dins(self, text: str) -> list[Detection]:
        hits: list[Detection] = []
        seen: set[tuple[int, int]] = set()
        for pattern in (self.DIN_RE, self.DIN_AFTER_DIRECTOR_RE):
            for m in pattern.finditer(text):
                start, end = m.start(1), m.end(1)
                if (start, end) in seen:
                    continue
                seen.add((start, end))
                hits.append(
                    Detection(
                        start=start,
                        end=end,
                        text=m.group(1),
                        pii_type="DIN",
                        detector=self.name,
                    )
                )
        return hits

    def _org_family_trusts(self, text: str) -> list[Detection]:
        hits: list[Detection] = []
        for m in self.ORG_FAMILY_TRUST_RE.finditer(text):
            raw = m.group(1)
            hits.append(
                Detection(
                    start=m.start(1),
                    end=m.end(1),
                    text=raw,
                    pii_type="ORG",
                    detector=self.name,
                    confidence=0.93,
                )
            )
        return hits

    def _org_legal(self, text: str) -> list[Detection]:
        hits: list[Detection] = []
        for m in self.ORG_LEGAL_RE.finditer(text):
            raw = m.group(1)
            parts = raw.split()
            while len(parts) > 2 and parts[0].casefold().strip(",.") in self._ORG_LEAD_STOP:
                parts = parts[1:]
            raw2 = " ".join(parts)
            if len(parts) < 2:
                continue
            if re.fullmatch(
                r"(?i)(?:the\s+)?(?:company|board|private|public|india)\s+limited",
                raw2,
            ):
                continue
            # Require a real proper name before the legal suffix
            if re.fullmatch(
                r"(?i)(?:private|public)\s+limited",
                raw2,
            ) or re.fullmatch(r"(?i)limited", raw2):
                continue
            core = re.sub(
                r"(?i)\s*(?:Private\s+Limited|Pvt\.?\s*Ltd\.?|Limited|Ltd\.?|LLP)$",
                "",
                raw2,
            ).strip()
            if len(core) < 3 or core.casefold() in {"private", "public", "india", "the"}:
                continue
            # Reject registration-id / digit-heavy lead tokens
            if any(re.search(r"\d{4,}", t) for t in parts):
                continue
            if not re.search(
                r"(?i)\b(?:Limited|Ltd\.?|LLP|Private Limited|Pvt\.?\s*Ltd\.?)$",
                raw2,
            ):
                continue
            # Relocate trimmed span inside the original match
            rel = raw.rfind(raw2)
            if rel < 0:
                continue
            start = m.start(1) + rel
            end = start + len(raw2)
            hits.append(
                Detection(
                    start=start,
                    end=end,
                    text=text[start:end],
                    pii_type="ORG",
                    detector=self.name,
                    confidence=0.95,
                )
            )
        return hits

    def _persons_board(self, text: str) -> list[Detection]:
        hits: list[Detection] = []
        seen: set[tuple[int, int]] = set()
        for pattern in (
            self.PERSON_BEFORE_DIRECTOR_RE,
            self.PERSON_CONTACT_RE,
            self.PERSON_BEFORE_EMAIL_TEL_RE,
            self.PERSON_SLASH_PAIR_RE,
        ):
            for m in pattern.finditer(text):
                start, end = m.start(1), m.end(1)
                raw = m.group(1)
                # Slash-pair gate: both sides look like people, not ratios
                if "/" in raw:
                    left, right = [x.strip() for x in raw.split("/", 1)]
                    if not (left and right and left[0].isupper() and right[0].isupper()):
                        continue
                    if any(ch.isdigit() for ch in raw):
                        continue
                    tokens = re.split(r"[\s/]+", raw)
                    if any(t.casefold() in self._SLASH_PAIR_BLOCK for t in tokens if t):
                        continue
                if (start, end) in seen:
                    continue
                seen.add((start, end))
                hits.append(
                    Detection(
                        start=start,
                        end=end,
                        text=raw,
                        pii_type="PERSON",
                        detector=self.name,
                        confidence=0.92,
                    )
                )
        return hits

    def _addresses(self, text: str) -> list[Detection]:
        hits: list[Detection] = []
        for m in self.ADDRESS_PIN_RE.finditer(text):
            start, end = m.start(), m.end()
            raw = m.group(0)
            # Safety: never keep a leading DIN line glued onto the address
            din_prefix = re.match(r"^\d{8}\s*", raw)
            if din_prefix:
                start += din_prefix.end()
                raw = text[start:end]
            if len(raw.strip()) < 12:
                continue
            head = raw[:50]
            if re.search(
                r"\b(?:Limited|Ltd\.?|LLP)\b", head, re.I
            ) and not re.search(
                r"\b(?:Plot|Flat|Road|Marg|Lane|Street|Village|Tower|Floor|S\.?\s*no)\b",
                head,
                re.I,
            ):
                continue
            # Drop prospectus non-addresses
            if re.search(
                r"(?i)acknowledgment slip|companies act|having its registered office|"
                r"our manufacturing facility located at",
                raw,
            ):
                continue
            if "\n" in raw[:12]:
                continue
            hits.append(
                Detection(
                    start=start,
                    end=end,
                    text=text[start:end],
                    pii_type="ADDRESS",
                    detector=self.name,
                )
            )
        return hits

    def _credit_cards(self, text: str) -> list[Detection]:
        if not self._on("CREDIT_CARD"):
            return []
        hits = []
        for m in self.CC_RE.finditer(text):
            raw = m.group(0)
            digits = re.sub(r"\D", "", raw)
            if not _luhn_ok(digits):
                continue
            hits.append(
                Detection(
                    start=m.start(),
                    end=m.end(),
                    text=raw,
                    pii_type="CREDIT_CARD",
                    detector=self.name,
                )
            )
        return hits

    def _dobs(self, text: str) -> list[Detection]:
        """Calendar DOBs with birth context only. Age: NN is intentionally excluded."""
        if not self._on("DOB"):
            return []
        hits = []
        for m in self.DOB_KEYWORD_RE.finditer(text):
            if m.lastindex:
                hits.append(
                    Detection(
                        start=m.start(1),
                        end=m.end(1),
                        text=m.group(1),
                        pii_type="DOB",
                        detector=self.name,
                    )
                )
            else:
                hits.append(
                    Detection(
                        start=m.start(),
                        end=m.end(),
                        text=m.group(0),
                        pii_type="DOB",
                        detector=self.name,
                    )
                )
        return hits
