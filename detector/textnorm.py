"""Text normalisation at the three matching levels used across the project.

Level 1, exact      ``canonical(text)``: strip, collapse whitespace, casefold.
                    The canonical ID is derived from it and reproduces the IDs
                    of the earlier study byte for byte.
Level 2, template   ``template(text)``: URLs, e-mail addresses, every token that
                    contains a digit, and greeted names are replaced by
                    placeholders; Unicode is folded and punctuation dropped.
                    Two messages that differ only in a link, an amount, a code
                    or the name they greet have the same template.
Level 3, near-dup   character 5-gram Jaccard similarity between templates
                    (see ``similarity.py``).

The masking here is deliberately aggressive. It is used only to decide whether
two messages are "the same message", never to extract facts: the facts layer
has its own, stricter URL parser.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata

ID_PREFIX = "SMX-LINK-"

_WS = re.compile(r"\s+")


def canonical(text: str) -> str:
    """Exact-match form: strip, collapse whitespace runs to one space, casefold."""

    return _WS.sub(" ", text.strip()).casefold()


def canonical_sha256(text: str) -> str:
    return hashlib.sha256(canonical(text).encode("utf-8")).hexdigest()


def case_id(text: str) -> str:
    """``"SMX-LINK-" + sha256(canonical(text))[:16].upper()``."""

    return ID_PREFIX + canonical_sha256(text)[:16].upper()


# --------------------------------------------------------------------------
# Template masking
# --------------------------------------------------------------------------

# Top-level domains accepted when a link is written without a scheme. This list
# only steers masking; the facts layer uses the public suffix list instead.
_MASK_TLDS = (
    "com|net|org|info|biz|co|io|me|ly|us|uk|ca|in|au|de|fr|es|it|nl|ru|cn|jp|br|mx|"
    "gl|gd|do|to|tv|cc|ws|mobi|app|dev|page|link|xyz|top|club|online|site|shop|store|"
    "live|vip|icu|cyou|work|win|loan|click|pw|tk|ml|ga|cf|gq|ai|edu|gov|mil|int|id|my|"
    "ph|sg|za|ng|ke|pk|bd|lk|np|ie|nz|ch|at|be|se|no|dk|fi|pl|pt|gr|tr|il|ae|sa|hk|tw|"
    "kr|th|vn|asia|eu|tech|space|fun|life|world|today|news|support|help|center|cloud|"
    "digital|email|network|services|solutions|company|group|agency|finance|bank|money|"
    "cash|credit|pro|name|tel|buzz|bid|trade|date|stream|download|review|party|science|"
    "racing|faith|cricket|accountant|men|gdn|rest|bar|fit|cfd|sbs|lol|mom|pics|quest|"
    "monster|bond|autos|boats|hair|skin|makeup|beauty|homes|yachts|motorcycles"
)

# Anonymisation placeholders. IMC25 was released with Presidio-style tags in place
# of links, numbers, dates and names (81% of its English rows carry at least one),
# and the NUS corpus uses <DECIMAL>. Left alone they are a source fingerprint: a
# classifier can learn "<DATE_TIME> means smishing". They are mapped onto the same
# tokens as the real values they replaced, so a redacted and an unredacted copy of
# one message look alike to every matcher and every model.
PLACEHOLDER_KIND = {
    "url": "url", "link": "url", "ip_address": "url",
    "email_address": "email", "email": "email",
    "phone_number": "phone",
    "date_time": "num", "decimal": "num", "us_driver_license": "num", "us_bank_number": "num",
    "uk_nhs": "num", "us_passport": "num", "medical_license": "num", "us_ssn": "num",
    "credit_card": "num", "us_itin": "num", "iban_code": "num", "crypto": "num", "number": "num",
    "named_entity": "name", "person": "name", "name": "name", "name redacted": "name",
    "redacted": "name", "location": "name", "nrp": "name", "organization": "name",
}
_PLACEHOLDER = re.compile(
    r"<\s*([A-Za-z][A-Za-z_ ]{1,24}?)\s*>|\[\s*(url|link|name|name redacted|redacted)\s*\]", re.IGNORECASE
)


def _placeholder_kind(match: re.Match[str]) -> str | None:
    key = (match.group(1) or match.group(2)).strip().casefold().replace("-", "_")
    return PLACEHOLDER_KIND.get(key) or PLACEHOLDER_KIND.get(key.replace(" ", "_"))


def has_placeholder(text: str) -> bool:
    return any(_placeholder_kind(m) for m in _PLACEHOLDER.finditer(text))


_URL = re.compile(
    r"""
    (?: h(?:tt|xx)ps?\s?:\s?//\s? | www\.)[^\s<>"']+                      # scheme or www.
    | (?<![@\w.-])
      (?: [a-z0-9] (?:[a-z0-9-]{0,61}[a-z0-9])? (?:\.|\[\.\]|\(\.\)) ){1,4}
      (?: %s ) (?![a-z0-9-])
      (?: :\d{2,5} )?
      (?: /[^\s<>"']* )?
    """
    % _MASK_TLDS,
    re.IGNORECASE | re.VERBOSE,
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.UNICODE)
_DIGIT_TOKEN = re.compile(r"\S*\d\S*")
_NOT_A_NAME = frozenset(
    """customer customers client clients member members user users subscriber valued sir madam
    friend friends all team mum mom dad there everyone guys folks you dear winner applicant
    candidate student students parent parents colleague colleagues resident patient guest
    account holder cardholder taxpayer beneficiary sir/madam""".split()
)
_GREETING = re.compile(
    r"\b(hi|hello|hey|dear|hola|greetings|congrats|congratulations)\b([,!]?\s+)"
    r"((?:(?:mr|mrs|ms|miss|dr)\.?\s+)?[A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+)?)",
    re.IGNORECASE,
)
_NON_WORD = re.compile(r"[^0-9a-z]+")
_PLACEHOLDER_RUN = re.compile(r"\b(numtok)(?: numtok)+\b")

URL_TOKEN = " urltok "
EMAIL_TOKEN = " emailtok "
NUM_TOKEN = " numtok "
NAME_TOKEN = " nametok "


def _mask_name(match: re.Match[str]) -> str:
    candidate = match.group(3)
    words = candidate.split()
    # A greeting followed by an ordinary capitalised word ("Dear Customer",
    # "Hi There") is part of the template, not a name.
    if not candidate[:1].isupper() or words[-1].casefold() in _NOT_A_NAME or words[0].casefold() in _NOT_A_NAME:
        return match.group(0)
    return match.group(1) + match.group(2) + NAME_TOKEN


def fold_unicode(text: str) -> str:
    """NFKC, then drop zero-width and control characters."""

    text = unicodedata.normalize("NFKC", text)
    return "".join(
        ch for ch in text if unicodedata.category(ch) not in {"Cf", "Cc", "Co", "Cs"} or ch in "\n\t "
    )


_TEMPLATE_TOKEN = {"url": URL_TOKEN, "email": EMAIL_TOKEN, "phone": NUM_TOKEN, "num": NUM_TOKEN, "name": NAME_TOKEN}


def _template_placeholder(match: re.Match[str]) -> str:
    kind = _placeholder_kind(match)
    return _TEMPLATE_TOKEN[kind] if kind else match.group(0)


def template(text: str) -> str:
    """Level-2 form. Deterministic, order-sensitive, placeholder-bearing."""

    text = fold_unicode(text)
    text = _PLACEHOLDER.sub(_template_placeholder, text)
    text = _EMAIL.sub(EMAIL_TOKEN, text)
    text = _URL.sub(URL_TOKEN, text)
    text = _GREETING.sub(_mask_name, text)
    text = _DIGIT_TOKEN.sub(NUM_TOKEN, text)
    text = text.casefold()
    text = _NON_WORD.sub(" ", text).strip()
    text = _PLACEHOLDER_RUN.sub(r"\1", text)
    return _WS.sub(" ", text)


def template_sha256(text: str) -> str:
    return hashlib.sha256(template(text).encode("utf-8")).hexdigest()


def shingle_text(template_text: str, n: int = 5) -> str:
    """Pad very short templates so every message yields at least one n-gram."""

    if len(template_text) < n:
        return template_text + "_" * (n - len(template_text))
    return template_text


# --------------------------------------------------------------------------
# Model view: what the text classifiers read
# --------------------------------------------------------------------------

MV_URL, MV_EMAIL, MV_PHONE, MV_NUM = "xxurl", "xxemail", "xxphone", "xxnum"
_MV_TOKEN = {"url": f" {MV_URL} ", "email": f" {MV_EMAIL} ", "phone": f" {MV_PHONE} ", "num": f" {MV_NUM} ", "name": " "}
_PHONE = re.compile(r"(?<![\w/.-])\+?\(?\d[\d\s().-]{5,}\d(?![\w/-])")
_CURRENCY_NUM = re.compile(r"([$£€₹¥])\s?(?=\d)")


def _mv_placeholder(match: re.Match[str]) -> str:
    kind = _placeholder_kind(match)
    return _MV_TOKEN[kind] if kind else match.group(0)


def _mv_phone(match: re.Match[str]) -> str:
    digits = sum(ch.isdigit() for ch in match.group(0))
    return f" {MV_PHONE} " if digits >= 7 else match.group(0)


def model_view(text: str) -> str:
    """Source-agnostic text for the classifiers.

    Links, e-mail addresses, phone numbers and digit-bearing tokens become fixed
    tokens whether the source shipped the real value or an anonymisation tag.
    Redacted names are dropped rather than tagged, because no other source tags
    names and a tag would mark the row's origin. Words, case and punctuation are
    kept. Link *content* is deliberately invisible here; it is the facts layer's
    job, where "not collected" is an explicit state.
    """

    text = fold_unicode(text)
    text = _PLACEHOLDER.sub(_mv_placeholder, text)
    text = _EMAIL.sub(f" {MV_EMAIL} ", text)
    text = _URL.sub(f" {MV_URL} ", text)
    text = _PHONE.sub(_mv_phone, text)
    text = _CURRENCY_NUM.sub(r" \1 ", text)
    text = _DIGIT_TOKEN.sub(lambda m: m.group(0) if m.group(0) in (MV_URL, MV_EMAIL, MV_PHONE, MV_NUM) else f" {MV_NUM} ", text)
    return _WS.sub(" ", text).strip()
