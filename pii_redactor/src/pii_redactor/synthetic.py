from __future__ import annotations

import re
from typing import Any

from faker import Faker

from .detectors.base import Detection
from .resolve import normalize_key


class SyntheticMapper:
    """
    Stable fake identity mapping.

    PERSON keys: full-name string equality only (casefold + whitespace-squeeze).
    Never merge on surname alone or role-title alone.
    """

    def __init__(self, policy: dict[str, Any]):
        seed = int(policy.get("seed", 42))
        self.fake = Faker()
        self.fake.seed_instance(seed)
        self.email_domain = (policy.get("synthetic") or {}).get(
            "email_domain", "example.com"
        )
        self._maps: dict[tuple[str, str], str] = {}
        # Ensure PERSON key mode is the locked policy
        mode = (policy.get("synthetic") or {}).get(
            "person_key_mode", "full_name_equality"
        )
        if mode != "full_name_equality":
            raise ValueError(
                "person_key_mode must be 'full_name_equality' "
                "(no surname/title merging)"
            )

    def entity_key(self, detection: Detection) -> str:
        # Full-string key only — callers must not pass surname fragments as merges
        return normalize_key(detection.text)

    def map_many(self, detections: list[Detection]) -> list[Detection]:
        for d in detections:
            if d.action != "REDACT":
                continue
            key = (d.pii_type, self.entity_key(d))
            if key not in self._maps:
                self._maps[key] = self._generate(d)
            d.replacement = self._maps[key]
        return detections

    def _generate(self, d: Detection) -> str:
        t = d.pii_type
        if t == "PERSON":
            return self.fake.name()
        if t == "ORG":
            return self.fake.company()
        if t == "EMAIL":
            local = re.sub(r"[^a-z0-9]", ".", self.fake.user_name().lower())
            return f"{local}@{self.email_domain}"
        if t == "PHONE":
            # Format-preserving India-shaped mobile
            return f"+91 {self.fake.msisdn()[3:13]}"
        if t == "ADDRESS":
            return self.fake.address().replace("\n", ", ")
        if t == "SSN":
            return self.fake.ssn()
        if t == "CREDIT_CARD":
            return self.fake.credit_card_number()
        if t == "DOB":
            return self.fake.date_of_birth(minimum_age=25, maximum_age=80).strftime(
                "%d/%m/%Y"
            )
        if t == "IP_ADDRESS":
            return self.fake.ipv4()
        if t == "PAN":
            return "ABCDE1234F"
        if t == "DIN":
            return f"{self.fake.random_number(digits=8, fix_len=True)}"
        if t == "CIN":
            return "U12345KA2020PTC123456"
        return self.fake.bothify(text="????####")
