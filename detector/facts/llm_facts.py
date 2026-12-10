"""Facts a language model reads off a message, each tied to a literal quote.

The model is asked what the message says, not whether it is a scam. Every item
comes with a quote, and ``verify`` keeps an item only if its quote is a literal
substring of the message: same characters, same case, same spacing. An item
whose quote fails is dropped, and what was dropped is counted, so the rest of
the system only ever sees statements it can point at in the text.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from ..llm.base import LLMRequest, LLMResponse

PROMPT_VERSION = "facts/1"
ACTIONS = ("click", "reply", "call", "pay", "credentials", "install", "other")
RELATIONSHIP_KINDS = ("order_or_tracking_number", "appointment_or_booking", "prior_signup", "addressed_by_name",
                      "account_detail", "conversation")

_FLAG = {
    "type": "object",
    "properties": {"present": {"type": "boolean"}, "quote": {"type": "string"}},
    "required": ["present", "quote"],
    "additionalProperties": False,
}
SCHEMA = {
    "type": "object",
    "properties": {
        "claimed_organization": {
            "type": "object",
            "properties": {"name": {"type": "string"}, "quote": {"type": "string"}},
            "required": ["name", "quote"],
            "additionalProperties": False,
        },
        "requested_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"action": {"type": "string", "enum": list(ACTIONS)}, "quote": {"type": "string"}},
                "required": ["action", "quote"],
                "additionalProperties": False,
            },
        },
        "threat_or_urgency": _FLAG,
        "prize_or_reward": _FLAG,
        "relationship_cues": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"kind": {"type": "string", "enum": list(RELATIONSHIP_KINDS)}, "quote": {"type": "string"}},
                "required": ["kind", "quote"],
                "additionalProperties": False,
            },
        },
        "bulk_promo": _FLAG,
        "opt_out": _FLAG,
    },
    "required": ["claimed_organization", "requested_actions", "threat_or_urgency", "prize_or_reward",
                 "relationship_cues", "bulk_promo", "opt_out"],
    "additionalProperties": False,
}

SYSTEM = """You read one SMS message and record what it says. You are not deciding whether it is a scam. A later step does that, and it needs plain observations it can check against the text, so the most useful thing you can do is report only what is written.

Every item you record needs a quote: the shortest exact run of characters, copied from the message, that shows the item. A program checks each quote with an exact substring match and discards any item whose quote fails. So copy the characters as they appear, with the same capitals, spacing, punctuation and spelling, mistakes included. Do not paraphrase, translate, correct, or join separate parts with "...". If the message does not show something, mark it not present (or leave the list empty) with an empty quote. Do not infer what is not written.

Some messages have had links, numbers or names replaced by tags such as <URL>, <PHONE_NUMBER> or <DATE_TIME>. Treat a tag as the thing it replaced, and quote it as written.

What to record

claimed_organization: the organisation the message says it is from or acts for, such as a bank, courier, government agency, shop, employer or online service. Put its common name in "name" and quote the place where the message names it. A brand that is only mentioned, such as the prize in "win an Amazon gift card", is not the sender. If no sender organisation is stated, leave both fields empty.

requested_actions: each thing the message asks the recipient to do, one entry per action.
  click        open a link or go to a website
  reply        answer by text, including replying with a keyword (opt-out wording such as "Reply STOP" goes under opt_out, not here)
  call         phone a number
  pay          make a payment, pay a fee, send money, buy gift cards
  credentials  give or confirm a password, PIN, one-time code, card or bank number, account login, government ID number, date of birth, or similar personal or financial details
  install      install or download an app or a file
  other        any other requested action

threat_or_urgency: the message states a loss or penalty if the recipient does not act (account suspended, parcel returned, legal action, a charge) or sets a deadline that presses them to act now.

prize_or_reward: the message says the recipient has won or is owed something: a prize, lottery win, refund, gift, free item, cash, compensation.

relationship_cues: details that suggest the sender already deals with this particular recipient, one entry per detail.
  order_or_tracking_number  a specific order, tracking, reference or ticket number
  appointment_or_booking    a specific appointment, booking, reservation or delivery slot
  prior_signup              wording that the recipient signed up, subscribed, registered or is a member
  addressed_by_name         the recipient is addressed by their own name
  account_detail            a specific detail of the recipient's account or transaction: last digits of a card, an exact amount or balance, the date of a transaction
  conversation              the message reads as part of a personal back-and-forth between people who know each other

bulk_promo: the message reads as advertising sent to many people: offers, discounts, sales, promo codes, marketing language.

opt_out: the message tells the recipient how to stop further messages ("Reply STOP", "txt STOP to 12345", "unsubscribe")."""


def build_request(text: str, item_id: str, config: dict) -> LLMRequest:
    return LLMRequest(
        stage="facts",
        system=SYSTEM,
        user=f"<message>\n{text}\n</message>",
        schema=SCHEMA,
        schema_name="sms_facts",
        max_tokens=config.get("facts_max_tokens", 3000),
        effort=config.get("effort", "low"),
        item_id=item_id,
    )


@dataclass
class LLMFacts:
    available: bool = False  # False: the call failed, was refused or returned unusable output
    unavailable_reason: str = ""
    claimed_org_name: str = ""
    claimed_org_quote: str = ""
    actions: dict[str, list[str]] = field(default_factory=dict)  # action -> verified quotes
    threat_or_urgency: str = ""  # verified quote, "" when absent or unverified
    prize_or_reward: str = ""
    relationship: dict[str, list[str]] = field(default_factory=dict)  # kind -> verified quotes
    bulk_promo: str = ""
    opt_out: str = ""
    quotes_offered: int = 0
    quotes_dropped: int = 0
    dropped: list[dict] = field(default_factory=list)  # what was claimed without a literal quote

    def as_dict(self) -> dict:
        return asdict(self)

    def has_action(self, action: str) -> bool:
        return bool(self.actions.get(action))


def is_literal(quote: str, text: str) -> bool:
    """A quote counts only if it is non-empty and appears in the message character for character."""

    return bool(quote) and bool(quote.strip()) and quote in text


def verify(data: dict | None, text: str, *, reason: str = "") -> LLMFacts:
    """Turn a model answer into facts, dropping every item whose quote is not literal."""

    if not isinstance(data, dict):
        return LLMFacts(available=False, unavailable_reason=reason or "no_answer")
    facts = LLMFacts(available=True)

    def check(field_name: str, value: str, quote) -> str:
        quote = quote if isinstance(quote, str) else ""
        facts.quotes_offered += 1
        if is_literal(quote, text):
            return quote
        facts.quotes_dropped += 1
        facts.dropped.append({"field": field_name, "value": value, "quote": quote})
        return ""

    org = data.get("claimed_organization") or {}
    name = str(org.get("name") or "").strip()
    if name:
        quote = check("claimed_organization", name, org.get("quote"))
        if quote:
            facts.claimed_org_name, facts.claimed_org_quote = name, quote
    for item in data.get("requested_actions") or []:
        action = item.get("action") if isinstance(item, dict) else None
        if action in ACTIONS:
            quote = check("requested_actions", action, item.get("quote"))
            if quote:
                facts.actions.setdefault(action, []).append(quote)
    for name in ("threat_or_urgency", "prize_or_reward", "bulk_promo", "opt_out"):
        flag = data.get(name) or {}
        if isinstance(flag, dict) and flag.get("present"):
            setattr(facts, name, check(name, "present", flag.get("quote")))
    for item in data.get("relationship_cues") or []:
        kind = item.get("kind") if isinstance(item, dict) else None
        if kind in RELATIONSHIP_KINDS:
            quote = check("relationship_cues", kind, item.get("quote"))
            if quote:
                facts.relationship.setdefault(kind, []).append(quote)
    return facts


def from_response(response: LLMResponse | None, text: str) -> LLMFacts:
    if response is None:
        return LLMFacts(available=False, unavailable_reason="not_run")
    if response.data is None:
        return LLMFacts(available=False, unavailable_reason=response.error or response.stop_reason or "no_answer")
    return verify(response.data, text)
