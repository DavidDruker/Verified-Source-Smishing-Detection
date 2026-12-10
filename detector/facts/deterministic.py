"""Facts that code can read off a message without a model: links, numbers, names.

Every field is either observed or explicitly unknown. ``link_evidence_collected``
says whether anyone followed the links; when it is False every link has the
outcome ``not_collected`` and no rule may draw a conclusion from that.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .. import psl as psl_mod
from ..registry import Registry
from . import links as links_mod
from . import urls as urls_mod

_PHONE = re.compile(r"(?<![\w/.-])\+?\(?\d[\d\s().-]{5,17}\d(?![\w/-])")
_DATE_LIKE = re.compile(r"\d{1,2}[./-]\d{1,2}[./-]\d{2,4}")
_EMAIL = urls_mod._EMAIL
_CURRENCY = re.compile(r"[$£€₹¥]|\b(?:usd|cad|gbp|eur|rs|inr|dollars?|pounds?)\b", re.IGNORECASE)


@dataclass
class DeterministicFacts:
    text: str
    urls: list[urls_mod.UrlFact] = field(default_factory=list)
    links: list[links_mod.LinkEvidence] = field(default_factory=list)  # one per entry of ``urls``
    link_evidence_collected: bool = False
    placeholders: dict[str, int] = field(default_factory=dict)
    phones: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    sender: dict = field(default_factory=lambda: {"known": False, "value": "", "type": ""})
    org_mentions: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def has_link(self) -> bool:
        """A link is written in the message, readable or redacted."""

        return bool(self.urls) or self.placeholders.get("url", 0) > 0


def phone_numbers(text: str) -> list[str]:
    out = []
    for match in _PHONE.finditer(text):
        raw = match.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if 7 <= len(digits) <= 15 and not _DATE_LIKE.fullmatch(raw):
            out.append(raw)
    return out


def extract(text: str, registry: Registry, *, suffix_list: psl_mod.PublicSuffixList | None = None,
            artifacts: list[dict] | None = None, sender: dict | None = None) -> DeterministicFacts:
    """Build the deterministic facts of one message.

    ``artifacts`` is the frozen link evidence for this message (None when nobody
    collected any). ``sender`` is ``{"value": ..., "type": ...}`` when the source
    recorded who sent the message.
    """

    suffix_list = suffix_list or psl_mod.default()
    facts = DeterministicFacts(text=text)
    facts.urls = urls_mod.extract(text, registry, suffix_list)
    facts.link_evidence_collected = artifacts is not None
    for artifact in artifacts or []:
        # A link the collector followed but the parser above did not find is still a link of the message.
        written = artifact.get("original_url", "")
        known = any(links_mod._same_url(url.raw, written) or links_mod._same_url(url.raw, artifact.get("normalized_url", ""))
                    for url in facts.urls)
        if written and not known:
            extra = urls_mod.parse(written, -1, registry, suffix_list, explicit=True)
            if extra:
                facts.urls.append(extra)
    facts.links = [links_mod.match_evidence(url.raw, artifacts, registry, suffix_list) for url in facts.urls]
    facts.placeholders = urls_mod.placeholder_counts(text)
    without_links = text
    for url in facts.urls:
        if url.start >= 0:
            without_links = without_links[: url.start] + " " * (url.end - url.start) + without_links[url.end :]
    facts.phones = phone_numbers(without_links)
    facts.emails = [m.group(0) for m in _EMAIL.finditer(text)]
    if sender and str(sender.get("value") or "").strip():
        facts.sender = {"known": True, "value": str(sender["value"]).strip(), "type": str(sender.get("type") or "")}
    facts.org_mentions = [{"organization": org.canonical_name, "matched": matched, "offset": offset}
                          for org, matched, offset in registry.mentions(text)]
    letters = [ch for ch in text if ch.isalpha()]
    facts.stats = {
        "chars": len(text),
        "words": len(text.split()),
        "upper_ratio": round(sum(ch.isupper() for ch in letters) / len(letters), 4) if letters else 0.0,
        "digit_ratio": round(sum(ch.isdigit() for ch in text) / len(text), 4) if text else 0.0,
        "exclamations": text.count("!"),
        "has_currency": bool(_CURRENCY.search(text)),
    }
    return facts
