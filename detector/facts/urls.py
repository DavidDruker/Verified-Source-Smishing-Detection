"""Links written in a message: find them, parse them, compare them to known brands.

Everything here is computed from the message text alone. Nothing is fetched.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field

from .. import psl as psl_mod
from ..registry import Registry
from ..textnorm import _PLACEHOLDER, _placeholder_kind

# Services whose links hide the destination. A link through one of these says
# nothing about where it ends, so its destination is unresolved until the chain
# has been followed.
SHORTENERS = frozenset(
    """bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at tiny.cc
    bit.do t.ly lnkd.in s.id v.gd qr.ae soo.gd clck.ru shorte.st adf.ly bl.ink short.io x.co
    tr.im cli.gs u.to j.mp dlvr.it trib.al snip.ly bitly.com urlz.fr tiny.one shrtco.de 2.gp
    rotf.lol t2m.io kutt.it hyperurl.co smarturl.it linktr.ee qrco.de me-qr.com page.link app.link
    onelink.me wa.me fb.me youtu.be g.co a.co amzn.to apple.co aka.ms spr.ly ms.spr.ly lihi.cc reurl.cc
    0rz.tw ppt.cc pse.is han.gl vo.la zpr.io gg.gg mcaf.ee cutt.us tinyurl.co t.cn dwz.cn url.cn""".split()
)

# Top-level domains that are also everyday words. "Win now.click here" is two sentences run
# together, not a link to now.click; a bare "word.word" ending in one of these, with no scheme,
# no "www." and no path, is kept as a link but marked low-confidence, and no rule fires on it.
WORD_TLDS = frozenset(
    """click link online live today top best win work world life email help support now here call
    me it is in at to no so my am be do us im pm id tv cc one new day fun cool red blue green black
    gold pink plus pro run show sale save rent pay money cash bank loan loans credit deals gift gifts
    free family city town house home land place zone center centre care team group social chat
    app page site web space cloud codes guide guru expert studio style fit love dating date
    review reviews news press report tips watch video photo photos pics game games bet poker""".split()
)

_SCHEME = re.compile(r"(?i)\b(?:h(?:tt|xx)ps?\s?:\s?//\s?|www\d?\.)[^\s<>\"'“”‘’]+")
_LABEL = r"[a-z0-9¡-￿](?:[a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?"
_BARE = re.compile(
    r"(?i)(?<![@\w.\-/])((?:%s(?:\.|\[\.\]|\(\.\)|\[dot\])){1,5}[a-z¡-￿][a-z0-9¡-￿-]{1,23})"
    r"(?![\w-])(?!@)(:\d{2,5})?([/?#][^\s<>\"'“”‘’]*)?" % _LABEL
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_TRAILING = ".,;:!?)]}>*'\"“”‘’…"
_DEFANG = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.IGNORECASE)

# Characters that are drawn like a Latin letter. Used only to ask "does this
# label read as a brand name without being it".
_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ո": "n", "ɡ": "g", "ɑ": "a", "ο": "o", "ν": "v", "α": "a", "ρ": "p",
    "τ": "t", "κ": "k", "ι": "i", "ε": "e", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ԛ": "q",
    "ԝ": "w", "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ß": "b",
})
_LEET = ({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b"},
         {"0": "o", "1": "i", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b"})


@dataclass
class Lookalike:
    organization: str
    kind: str  # homoglyph | edit_distance | embedded_official_domain | brand_component | brand_substring
    brand_token: str
    label: str
    distance: int = 0
    strong: bool = False  # strong: fires on its own; weak: only when the message names the organisation


@dataclass
class UrlFact:
    raw: str
    start: int
    end: int
    explicit: bool  # written with a scheme, "www." or a path; False for a bare "name.tld"
    low_confidence: bool = False  # bare "word.word" whose ending is an everyday word; may not be a link
    repaired: bool = False  # written with a space or line break inside it and joined back together
    scheme: str = ""
    host: str = ""  # ASCII form
    host_unicode: str = ""
    port: str = ""
    has_path: bool = False
    has_userinfo: bool = False
    is_ip: bool = False
    is_idn: bool = False
    defanged: bool = False
    suffix: str = ""
    registered_domain: str | None = None
    is_shortener: bool = False
    owner: str = ""  # registry organisation that owns the registered domain, if any
    owner_kind: str = ""  # official | affiliated | ""
    lookalikes: list[Lookalike] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _strip_accents(text: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))


def skeletons(label: str) -> set[str]:
    """Latin look-alike readings of a label: confusable letters, accents, digit-for-letter swaps."""

    base = _strip_accents(label.lower().translate(_CONFUSABLE)).replace("vv", "w").replace("rn", "m")
    plain = _strip_accents(label.lower().translate(_CONFUSABLE))
    out = set()
    for candidate in (base, plain):
        for table in _LEET:
            out.add("".join(table.get(ch, ch) for ch in candidate))
    return out


def osa_distance(a: str, b: str, cap: int = 3) -> int:
    """Edit distance with adjacent transpositions (optimal string alignment), capped."""

    if abs(len(a) - len(b)) >= cap:
        return cap
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                current[j] = min(current[j], previous2[j - 2] + 1)
        previous2, previous = previous, current
    return min(previous[-1], cap)


def brand_tokens(registry: Registry, suffix_list: psl_mod.PublicSuffixList) -> list[tuple[str, str]]:
    """``(token, organisation)`` pairs a domain label can be compared with."""

    tokens: dict[str, str] = {}
    for org in registry.organizations:
        for domain in org.official_domains:
            suffix, registered, _ = suffix_list.split(domain)
            label = (registered or domain)[: -(len(suffix) + 1)] if registered else domain
            tokens.setdefault(label, org.canonical_name)
            for part in label.split("-"):
                if len(part) >= 4:
                    tokens.setdefault(part, org.canonical_name)
        for name in org.names:
            if "." in name:
                continue
            compact = re.sub(r"[^0-9a-z]", "", name.lower())
            if len(compact) >= 2:
                tokens.setdefault(compact, org.canonical_name)
    return sorted(tokens.items())


def _lookalikes(fact: UrlFact, registry: Registry, suffix_list: psl_mod.PublicSuffixList) -> list[Lookalike]:
    if fact.is_ip or not fact.registered_domain or fact.owner:
        return []  # an IP has no name to imitate; a domain a registry organisation owns is not an imposter
    hits: dict[tuple[str, str], Lookalike] = {}
    host_u = fact.host_unicode
    labels = [label for label in host_u.split(".") if label]
    registered_label = psl_mod.to_unicode(fact.registered_domain)[: -(len(psl_mod.to_unicode(fact.suffix)) + 1)]

    def add(hit: Lookalike) -> None:
        key = (hit.organization, hit.kind)
        if key not in hits:
            hits[key] = hit

    for org in registry.organizations:
        for domain in (*org.official_domains,):
            hyphenated = r"(?<![a-z0-9])" + re.escape(domain.replace(".", "-")) + r"(?![a-z0-9])"
            if f".{domain}." in f".{fact.host}." or re.search(hyphenated, fact.host):
                add(Lookalike(org.canonical_name, "embedded_official_domain", domain, fact.host, strong=True))

    components = [part for label in labels for part in re.split(r"[-_]", label) if part]
    registered_components = [part for part in re.split(r"[-_]", registered_label) if part]
    joined = {a + b for a, b in zip(components, components[1:])}
    for token, org_name in brand_tokens(registry, suffix_list):
        # 1. reads as the brand but is not spelled as it
        if len(token) >= 4:
            for candidate in {registered_label, *registered_components}:
                if candidate != token and token in skeletons(candidate):
                    add(Lookalike(org_name, "homoglyph", token, candidate, strong=True))
        # 2. one edit away from the brand
        if len(token) >= 5 and registered_label != token:
            for reading in skeletons(registered_label):
                distance = osa_distance(reading, token)
                if distance == 1:
                    add(Lookalike(org_name, "edit_distance", token, registered_label, 1, strong=len(token) >= 7))
                    break
        # 3. the brand name used as a piece of someone else's domain
        if token in components or token in joined:
            if registered_label != token:  # "brand.othertld" is unresolved ownership, not an imitation
                add(Lookalike(org_name, "brand_component", token, host_u))
        elif len(token) >= 6 and token in registered_label and registered_label != token:
            add(Lookalike(org_name, "brand_substring", token, registered_label))
    return list(hits.values())


def _clean(raw: str) -> str:
    text = raw
    while text and text[-1] in _TRAILING:
        if text[-1] == ")" and text.count("(") >= text.count(")"):
            break
        text = text[:-1]
    return text


def parse(raw: str, start: int, registry: Registry, suffix_list: psl_mod.PublicSuffixList,
          *, explicit: bool) -> UrlFact | None:
    cleaned = _clean(raw)
    if not cleaned:
        return None
    fact = UrlFact(raw=cleaned, start=start, end=start + len(cleaned), explicit=explicit)
    work = _DEFANG.sub(".", cleaned)
    fact.defanged = work != cleaned or cleaned.lower().startswith("hxxp")
    match = re.match(r"(?i)^(h(?:tt|xx)ps?)\s?:\s?//\s?", work)
    if match:
        fact.scheme = match.group(1).lower().replace("xx", "tt")
        work = work[match.end():]
    authority = re.split(r"[/?#]", work, maxsplit=1)[0]
    fact.has_path = len(work) > len(authority) + 1
    if "@" in authority:
        fact.has_userinfo = True
        authority = authority.rsplit("@", 1)[1]
    host, _, port = authority.partition(":")
    if port and not port.isdigit():
        return None
    fact.port = port
    host = unicodedata.normalize("NFKC", host).strip(".").lower()
    if not host or "." not in host or ".." in host:
        return None
    fact.is_ip = bool(_IPV4.match(host))
    fact.host = psl_mod.to_ascii(host)
    fact.host_unicode = psl_mod.to_unicode(fact.host)
    fact.is_idn = not host.isascii() or "xn--" in fact.host
    if fact.is_ip:
        return fact
    fact.suffix, fact.registered_domain, listed = suffix_list.split(fact.host)
    if not listed or fact.registered_domain is None:
        return None  # not a real public suffix: "e.g", "a.m", a file name
    fact.is_shortener = fact.registered_domain in SHORTENERS or fact.host in SHORTENERS
    owner, kind = registry.owner_of(fact.registered_domain)
    if owner:
        fact.owner, fact.owner_kind = owner.canonical_name, kind
    fact.lookalikes = _lookalikes(fact, registry, suffix_list)
    return fact


def extract(text: str, registry: Registry, suffix_list: psl_mod.PublicSuffixList | None = None) -> list[UrlFact]:
    """Every link written in ``text``, in order, without duplicates of the same span."""

    suffix_list = suffix_list or psl_mod.default()
    found: list[UrlFact] = []
    taken: list[tuple[int, int]] = []
    for match in _SCHEME.finditer(text):
        fact = parse(match.group(0), match.start(), registry, suffix_list, explicit=True)
        if fact is None:
            # A link broken by a stray space or line break ("https://apps.a pple.com/x"): the first
            # piece is not a valid host on its own, so try it joined to the next piece.
            rest = re.match(r"\s{1,2}(\S+)", text[match.end():])
            if rest:
                joined = parse(match.group(0) + rest.group(1), match.start(), registry, suffix_list, explicit=True)
                if joined:
                    joined.raw = text[match.start(): match.end() + rest.end()]
                    joined.end = match.end() + rest.end()
                    joined.repaired = True
                    fact = joined
        if fact:
            found.append(fact)
            taken.append((fact.start, fact.end))
    masked = list(text)
    for a, b in taken:
        masked[a:b] = " " * (b - a)
    for match in _EMAIL.finditer(text):
        masked[match.start():match.end()] = " " * (match.end() - match.start())
    scan = "".join(masked)
    for match in _BARE.finditer(scan):
        raw = match.group(0)
        has_path = bool(match.group(3))
        tld = _DEFANG.sub(".", match.group(1)).rsplit(".", 1)[1]
        # "Call now.Reply stop": a capitalised word after a full stop is a new sentence, not a
        # top-level domain. A real bare domain is written in one case.
        if not has_path and tld[:1].isupper() and not match.group(1).isupper():
            continue
        if not has_path and re.fullmatch(r"[\d.]+", match.group(1)):
            continue
        fact = parse(raw, match.start(), registry, suffix_list, explicit=has_path)
        if fact and not fact.is_ip:
            fact.low_confidence = (not has_path and fact.host.count(".") == 1 and tld.lower() in WORD_TLDS
                                   and not fact.owner and not fact.is_shortener)
            found.append(fact)
    found.sort(key=lambda fact: fact.start)
    return found


def placeholder_counts(text: str) -> dict[str, int]:
    """Anonymisation tags by kind: a link or number that was there but cannot be read."""

    counts = {"url": 0, "email": 0, "phone": 0, "num": 0, "name": 0}
    for match in _PLACEHOLDER.finditer(text):
        kind = _placeholder_kind(match)
        if kind:
            counts[kind] += 1
    return counts
