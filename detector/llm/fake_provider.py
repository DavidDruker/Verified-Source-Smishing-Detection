"""A stand-in model for offline tests and dry runs. It never leaves the machine.

It answers from keywords, so its output means nothing as a measurement. It
exists to exercise the plumbing: schemas, quote checking (it deliberately
returns a non-literal quote now and then), caching, features, the combiner and
the report. Runs made with it are stored under the run tag "fake" and can never
be mistaken for real ones.
"""

from __future__ import annotations

import hashlib
import re

from .base import LLMRequest, LLMResponse

_MESSAGE = re.compile(r"<message>\n(.*?)\n</message>", re.DOTALL)
_KEYWORDS = {
    "click": r"https?://\S+|www\.\S+|<URL>|\bclick\b|\bvisit\b",
    "reply": r"\breply\b|\btext back\b",
    "call": r"\bcall\b",
    "pay": r"\bpay\b|\bfee\b|\bpayment\b",
    "credentials": r"\bverify\b|\bpassword\b|\bPIN\b|\bconfirm your\b|\blog ?in\b",
    "install": r"\bdownload\b|\binstall\b",
}
_FLAGS = {
    "threat_or_urgency": r"\bsuspend\w*|\burgent\w*|\bimmediately\b|\bexpire\w*|\bwithin \d+ ?(?:hours?|hrs?|days?)",
    "prize_or_reward": r"\bwon\b|\bwinner\b|\bprize\b|\bfree\b|\breward\w*|\brefund\b",
    "bulk_promo": r"\boffer\w*|\bsale\b|\d+% ?off|\bdiscount\w*|\bpromo\w*|\bdeal\w*",
    "opt_out": r"\b(?:reply|text|txt) stop\b|\bstop to \d+|\bunsubscribe\b|\bopt.?out\b",
}
_ORGS = r"\b(?:RBC|TD|Canada Post|Amazon|UPS|FedEx|Netflix|PayPal|Apple|Microsoft|USPS|IRS|CRA|Rogers|Bell|Telus|Interac)\b"


class FakeProvider:
    name = "fake"

    def __init__(self, config: dict | None = None):
        self.model = "fake-keyword-model"

    def complete(self, request: LLMRequest) -> LLMResponse:
        found = _MESSAGE.search(request.user)
        text = found.group(1) if found else request.user
        if request.stage == "facts":
            data = self._facts(text)
        else:
            data = self._judgement(text)
        return LLMResponse(data=data, raw_text="", stop_reason="end_turn", provider=self.name, model=self.model,
                           served_model=self.model, usage={"input": 0, "output": 0, "cache_read": 0, "cache_write": 0},
                           latency_s=0.0)

    @staticmethod
    def _first(pattern: str, text: str) -> str:
        match = re.search(pattern, text, re.IGNORECASE)
        return match.group(0) if match else ""

    def _facts(self, text: str) -> dict:
        sloppy = int(hashlib.sha256(text.encode("utf-8")).hexdigest(), 16) % 7 == 0
        org = re.search(_ORGS, text)
        actions = []
        for action, pattern in _KEYWORDS.items():
            quote = self._first(pattern, text)
            if quote:
                # Now and then return a "tidied" quote, as a real model sometimes does, so the
                # literal-substring check has something to drop.
                actions.append({"action": action, "quote": quote.upper() + " " if sloppy and action == "click" else quote})
        flags = {}
        for name, pattern in _FLAGS.items():
            quote = self._first(pattern, text)
            flags[name] = {"present": bool(quote), "quote": quote}
        cues = []
        number = self._first(r"\b(?:order|tracking|ref(?:erence)?)\s*(?:no\.?|number|#)?\s*[:#]?\s*[A-Z0-9-]{5,}", text)
        if number:
            cues.append({"kind": "order_or_tracking_number", "quote": number})
        named = re.search(r"\b(?:Hi|Hello|Dear)\s+([A-Z][a-z]+)\b", text)
        if named and named.group(1).lower() not in ("customer", "user", "member", "there"):
            cues.append({"kind": "addressed_by_name", "quote": named.group(0)})
        return {
            "claimed_organization": {"name": org.group(0) if org else "", "quote": org.group(0) if org else ""},
            "requested_actions": actions,
            "relationship_cues": cues,
            **flags,
        }

    def _judgement(self, text: str) -> dict:
        lowered = text.lower()
        phishing = 10 + 25 * bool(re.search(_KEYWORDS["credentials"], text, re.IGNORECASE)) \
            + 20 * bool(re.search(_FLAGS["threat_or_urgency"], text, re.IGNORECASE)) \
            + 15 * bool(re.search(r"https?://|www\.|<url>", lowered)) + 10 * bool(re.search(_KEYWORDS["pay"], text, re.IGNORECASE))
        spam = 5 + 35 * bool(re.search(_FLAGS["bulk_promo"], text, re.IGNORECASE)) + 20 * bool(re.search(_FLAGS["opt_out"], text, re.IGNORECASE)) \
            + 15 * bool(re.search(_FLAGS["prize_or_reward"], text, re.IGNORECASE))
        legitimate = max(5, 100 - phishing - spam)
        total = phishing + spam + legitimate
        scores = {"phishing": round(100 * phishing / total), "spam": round(100 * spam / total)}
        scores["legitimate"] = 100 - scores["phishing"] - scores["spam"]
        label = max(scores, key=scores.get)
        return {"label": label, "p_phishing": scores["phishing"], "p_spam": scores["spam"],
                "p_legitimate": scores["legitimate"], "reason": "keyword stand-in, not a model"}
