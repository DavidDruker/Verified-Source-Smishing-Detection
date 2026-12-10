"""The model's overall judgement: a three-way label with probabilities.

The packet holds the message, the link evidence that was actually obtained, and
a collection-status block that marks everything that was not obtained as
UNRESOLVED. It holds nothing else: no rule output, no look-alike flag, no brand
check. A field that can be read as negative raises false positives even when
the prompt says to ignore it, so such fields are kept out and handled in code.

Spam is its own label here. The earlier prompts told the model to file spam
under "malicious"; that instruction is not carried over. Whether spam counts as
malicious is decided afterwards, in ``outputs.collapse``, and only for the
comparison with the earlier paper.

``plain_request`` is the comparison baseline: the same model, the same labels,
the message alone.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .facts.deterministic import DeterministicFacts
from .llm.base import LLMRequest, LLMResponse

PROMPT_VERSION = "judgement/1"
LABELS = ("phishing", "spam", "legitimate")
PAGE_TEXT_CHARS = 1500
WHOIS_CHARS = 500
DESCRIPTION_CHARS = 700
BRAND_RESULTS = 3

SCHEMA = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": list(LABELS)},
        "p_phishing": {"type": "integer"},
        "p_spam": {"type": "integer"},
        "p_legitimate": {"type": "integer"},
        "reason": {"type": "string"},
    },
    "required": ["label", "p_phishing", "p_spam", "p_legitimate", "reason"],
    "additionalProperties": False,
}

_LABEL_TEXT = """Labels

phishing: the message tries to deceive the recipient into harm, such as giving up credentials, payment or personal data, installing something, or paying a made-up fee. It usually impersonates an organisation or a person, or invents a pretext.

spam: unsolicited bulk commercial messaging that is not trying to steal anything, such as advertising, promotions, marketing blasts and lead generation, including pushy or low-quality ones. Spam is a nuisance, not an attack. Unwanted advertising is not phishing, and a suspicious message is not spam.

legitimate: a message a real person or organisation plausibly sent to this recipient for an ordinary purpose, such as personal conversation, transactional notices, appointment reminders, one-time codes, service updates, and marketing the recipient evidently signed up for."""

_OUTPUT_TEXT = """Output

label: your single best label.
p_phishing, p_spam, p_legitimate: whole-number percentages that sum to 100, giving your probability for each label. Code combines them with other signals, so honest, calibrated numbers are more useful than cautious ones.
reason: one or two sentences naming the observations that decided it."""

SYSTEM = f"""You assess one SMS message for a security help desk and give a three-way label with probabilities.

{_LABEL_TEXT}

What you are given

1. The message.
2. Link evidence that a collector obtained earlier by following the message's links: where each link ended, the text of the page, a description of a screenshot, domain registration data, and web search results for brands the message names. It was collected once, later than the message was sent.
3. A collection status block that says, for each piece of evidence, whether it was obtained.

How to read missing evidence

Evidence that was not obtained is UNRESOLVED. It is not a finding. Links expire, hosts block collectors, and many messages are checked with no collection at all, so a missing page, a failed lookup or "not collected" says nothing about whether a message is phishing, spam or legitimate. Judge from the message and from the evidence that is present. When the evidence that would settle the question is missing, show that with less extreme probabilities, not by leaning towards a label.

{_OUTPUT_TEXT}"""

PLAIN_SYSTEM = f"""You assess one SMS message and give a three-way label with probabilities. You are given only the message.

{_LABEL_TEXT}

{_OUTPUT_TEXT}"""


def _clip(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rstrip() + " [truncated]"


def _status_line(index: int, url, link) -> str:
    if link.outcome == "not_collected":
        return f"Link {index}: NOT COLLECTED. Where it leads and what it shows are UNRESOLVED."
    chain = bool(link.chain)
    unresolved = [name for name, present in (("page text", link.page_text), ("screenshot description", link.screenshot_description),
                                             ("domain registration", link.whois_text)) if not present]
    if not chain:
        unresolved.insert(0, "end point")
    parts = [
        f"name resolved: {'no' if link.outcome == 'dns_dead' else ('yes' if chain else 'UNRESOLVED')}",
        f"response chain recorded: {'yes' if chain else 'no'}",
        f"final HTTP status: {link.terminal_status if link.terminal_status is not None else 'UNRESOLVED'}",
        f"page text: {'obtained' if link.page_text else 'not obtained'}",
        f"screenshot: {'obtained' if link.screenshot_description else 'not obtained'}",
        f"domain registration: {'obtained' if link.whois_text else 'not obtained'}",
    ]
    tail = f" UNRESOLVED: {', '.join(unresolved)}." if unresolved else ""
    return f"Link {index}: " + "; ".join(parts) + "." + tail


def build_packet(det: DeterministicFacts, brand_search: dict | None = None) -> str:
    """The user turn: message, obtained evidence, collection status."""

    lines = ["MESSAGE", "<message>", det.text, "</message>", ""]
    collected = [(i, url, link) for i, (url, link) in enumerate(zip(det.urls, det.links), 1) if link.outcome != "not_collected"]
    lines.append("LINK EVIDENCE")
    if not collected:
        lines.append("None was collected for this message.")
    for index, url, link in collected:
        lines.append(f"Link {index}: {url.raw}")
        if link.chain:
            lines.append("  response chain: " + " -> ".join(f"{hop['status_code']} {hop['url']}" for hop in link.chain))
        if link.page_text:
            lines.append(f"  page text: {_clip(link.page_text, PAGE_TEXT_CHARS)}")
        if link.page_summary:
            lines.append(f"  page summary: {_clip(link.page_summary, DESCRIPTION_CHARS)}")
        if link.screenshot_description:
            lines.append(f"  screenshot description: {_clip(link.screenshot_description, DESCRIPTION_CHARS)}")
        if link.whois_text:
            lines.append(f"  domain registration: {_clip(link.whois_text, WHOIS_CHARS)}")
    if brand_search:
        shown = {brand: results[:BRAND_RESULTS] for brand, results in brand_search.items() if results}
        if shown:
            lines += ["", "WEB SEARCH RESULTS FOR BRANDS NAMED IN THE MESSAGE"]
            lines += [f"  {brand}: " + ", ".join(str(r) for r in results) for brand, results in shown.items()]
    lines += ["", "COLLECTION STATUS"]
    if not det.urls and not det.placeholders.get("url", 0):
        lines.append("The message contains no link, so there was nothing to collect.")
    elif not det.link_evidence_collected:
        lines.append("Link evidence: NOT COLLECTED for this message. Where its links lead and what they show are UNRESOLVED.")
    else:
        lines += [_status_line(i, url, link) for i, (url, link) in enumerate(zip(det.urls, det.links), 1)]
    if det.placeholders.get("url", 0):
        lines.append("A link in the message was replaced by a tag before release; its address is UNRESOLVED.")
    return "\n".join(lines)


def build_request(det: DeterministicFacts, item_id: str, config: dict, brand_search: dict | None = None) -> LLMRequest:
    return LLMRequest(
        stage="judgement", system=SYSTEM, user=build_packet(det, brand_search), schema=SCHEMA,
        schema_name="sms_judgement", max_tokens=config.get("judgement_max_tokens", 3000),
        effort=config.get("effort", "low"), item_id=item_id,
    )


def plain_request(text: str, item_id: str, config: dict) -> LLMRequest:
    return LLMRequest(
        stage="plain_baseline", system=PLAIN_SYSTEM, user=f"<message>\n{text}\n</message>", schema=SCHEMA,
        schema_name="sms_judgement", max_tokens=config.get("judgement_max_tokens", 3000),
        effort=config.get("effort", "low"), item_id=item_id,
    )


@dataclass
class Judgement:
    available: bool = False
    unavailable_reason: str = ""
    label: str = ""
    p_phishing: float = 0.0
    p_spam: float = 0.0
    p_legitimate: float = 0.0
    reason: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def parse(data: dict | None, *, reason: str = "") -> Judgement:
    """Validate a model answer. Probabilities are clamped and rescaled to sum to one."""

    if not isinstance(data, dict) or data.get("label") not in LABELS:
        return Judgement(available=False, unavailable_reason=reason or "no_answer")
    raw = []
    for name in ("p_phishing", "p_spam", "p_legitimate"):
        value = data.get(name)
        raw.append(min(100.0, max(0.0, float(value))) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0)
    total = sum(raw)
    if total <= 0:  # no usable numbers: fall back to the stated label, mildly
        raw = [70.0 if label == data["label"] else 15.0 for label in LABELS]
        total = 100.0
    p = [value / total for value in raw]
    return Judgement(True, "", data["label"], p[0], p[1], p[2], str(data.get("reason") or "")[:600])


def from_response(response: LLMResponse | None) -> Judgement:
    if response is None:
        return Judgement(available=False, unavailable_reason="not_run")
    if response.data is None:
        return Judgement(available=False, unavailable_reason=response.error or response.stop_reason or "no_answer")
    return parse(response.data)
