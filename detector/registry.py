"""Organisation registry and reviewed policies: data, loaded and matched here.

Two kinds of domain are kept apart on purpose.

``official_domains``              reviewed. Only these let rule 1 say that a
                                  message matches the organisation's channels.
``affiliated_domains_unreviewed`` plausible but not reviewed. They can never
                                  make a message "official", but they stop the
                                  look-alike and "sent elsewhere" rules from
                                  calling a real company domain an imposter.

A policy fires rule 2 only while its review is current: the recorded excerpt
was found on the official page within the review window. A stale policy is
cited as unresolved and never fires.
"""

from __future__ import annotations

import datetime as dt
import functools
import hashlib
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .paths import PACKAGE_ROOT

REGISTRY_DIR = PACKAGE_ROOT / "data" / "registry"
ORGANIZATIONS_PATH = REGISTRY_DIR / "organizations.json"
POLICIES_PATH = REGISTRY_DIR / "policies.json"

_NON_ALNUM = re.compile(r"[^0-9a-z]+")


def _key(name: str) -> str:
    return _NON_ALNUM.sub(" ", name.casefold()).strip()


@dataclass(frozen=True)
class Organization:
    canonical_name: str
    aliases: tuple[str, ...]
    official_domains: tuple[str, ...]
    affiliated_domains: tuple[str, ...]
    official_senders: tuple[str, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return (self.canonical_name, *self.aliases)


@dataclass(frozen=True)
class Policy:
    id: str
    organization: str
    prohibited_actions: tuple[str, ...]
    channel: str
    excerpt: str
    source_url: str
    reviewed_at: str
    review_window_days: int
    excerpt_found_at_review: bool
    content_sha256: str

    def status(self, on: dt.date) -> str:
        """``current`` or ``stale`` on a given day."""

        if not self.excerpt_found_at_review:
            return "stale"
        reviewed = dt.date.fromisoformat(self.reviewed_at[:10])
        return "current" if 0 <= (on - reviewed).days <= self.review_window_days else "stale"


@dataclass
class Registry:
    organizations: list[Organization]
    policies: list[Policy]
    as_of: dt.date
    _by_key: dict[str, Organization] = field(default_factory=dict, repr=False)
    _mention: list[tuple[re.Pattern[str], Organization]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        for org in self.organizations:
            for name in org.names:
                self._by_key.setdefault(_key(name), org)
                # A short all-capitals alias ("TD", "UPS", "IRS") is matched with its case, so that
                # "ups" in "follow-ups" or "td" inside a word is not read as the company.
                short = len(name) <= 4
                pattern = r"(?<![A-Za-z0-9])" + re.escape(name).replace(r"\ ", r"\s+") + r"(?![A-Za-z0-9])"
                self._mention.append((re.compile(pattern, 0 if short else re.IGNORECASE), org))

    # ---- organisations -------------------------------------------------

    def resolve(self, name: str | None) -> Organization | None:
        """Match a name an extractor produced to a registry organisation, or None."""

        if not name:
            return None
        key = _key(name)
        if key in self._by_key:
            return self._by_key[key]
        padded = f" {key} "
        hits = {org.canonical_name: org for known, org in self._by_key.items()
                if len(known) >= 3 and f" {known} " in padded}
        return next(iter(hits.values())) if len(hits) == 1 else None

    def mentions(self, text: str) -> list[tuple[Organization, str, int]]:
        """Registry organisations named in a text: ``(organisation, matched text, offset)``."""

        seen: dict[str, tuple[Organization, str, int]] = {}
        for pattern, org in self._mention:
            match = pattern.search(text)
            if match and (org.canonical_name not in seen or match.start() < seen[org.canonical_name][2]):
                seen[org.canonical_name] = (org, match.group(0), match.start())
        return sorted(seen.values(), key=lambda item: item[2])

    def owner_of(self, registered_domain: str | None) -> tuple[Organization | None, str]:
        """Who a registered domain belongs to: ``(organisation, "official" | "affiliated" | "")``."""

        if not registered_domain:
            return None, ""
        for org in self.organizations:
            if registered_domain in org.official_domains:
                return org, "official"
        for org in self.organizations:
            if registered_domain in org.affiliated_domains:
                return org, "affiliated"
        return None, ""

    # ---- policies ------------------------------------------------------

    def policies_for(self, org: Organization) -> list[Policy]:
        return [policy for policy in self.policies if policy.organization == org.canonical_name]


def _load_json(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load(as_of: dt.date | None = None) -> Registry:
    """Load the registry. ``as_of`` fixes the day policy freshness is judged on."""

    orgs = [
        Organization(
            canonical_name=o["canonical_name"],
            aliases=tuple(o.get("aliases", [])),
            official_domains=tuple(o.get("official_domains", [])),
            affiliated_domains=tuple(o.get("affiliated_domains_unreviewed", [])),
            official_senders=tuple(o.get("official_senders", [])),
        )
        for o in _load_json(ORGANIZATIONS_PATH)["organizations"]
    ]
    raw = _load_json(POLICIES_PATH)
    policies = [
        Policy(
            id=p["id"], organization=p["organization"], prohibited_actions=tuple(p["prohibited_actions"]),
            channel=p.get("channel", "sms"), excerpt=p["excerpt"], source_url=p["source_url"],
            reviewed_at=p["reviewed_at"], review_window_days=int(p.get("review_window_days", 30)),
            excerpt_found_at_review=bool(p.get("excerpt_found_at_review", False)),
            content_sha256=p.get("content_sha256", ""),
        )
        for p in raw["policies"]
    ]
    day = as_of or dt.date.fromisoformat(raw.get("evaluation_as_of") or dt.date.today().isoformat())
    return Registry(orgs, policies, day)


@functools.lru_cache(maxsize=1)
def default() -> Registry:
    return load()


# --------------------------------------------------------------------------
# Policy re-check (network; run by hand, once per review)
# --------------------------------------------------------------------------


class _TextOnly(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def page_text(html: str) -> str:
    parser = _TextOnly()
    parser.feed(html)
    return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()


def excerpt_present(excerpt: str, text: str) -> bool:
    """True when the excerpt's letters and digits appear, in order, in the page text."""

    squash = lambda value: _NON_ALNUM.sub("", value.casefold().replace("’", "'"))
    return squash(excerpt) in squash(text)


def recheck_policies(today: dt.date | None = None) -> list[dict]:
    """Fetch each policy's official page once and record whether its excerpt is still there."""

    import httpx

    today = today or dt.date.today()
    raw = _load_json(POLICIES_PATH)
    report = []
    headers = {"User-Agent": "Mozilla/5.0 (compatible; policy-review/1.0)", "Accept-Language": "en"}
    for policy in raw["policies"]:
        entry = {"id": policy["id"], "source_url": policy["source_url"]}
        try:
            reply = httpx.get(policy["source_url"], headers=headers, timeout=45, follow_redirects=True)
            text = page_text(reply.text)
            found = reply.status_code == 200 and excerpt_present(policy["excerpt"], text)
            entry.update(http_status=reply.status_code, final_url=str(reply.url), text_chars=len(text), excerpt_found=found)
            policy["last_recheck"] = {
                "date": today.isoformat(), "http_status": reply.status_code, "excerpt_found": found,
                "page_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "method": "automated fetch of the official page; excerpt compared on letters and digits only",
            }
            if found:
                policy["reviewed_at"] = today.isoformat()
                policy["excerpt_found_at_review"] = True
        except Exception as exc:  # network failure: the policy keeps its old review date
            entry.update(error=f"{type(exc).__name__}: {str(exc)[:160]}")
            policy["last_recheck"] = {"date": today.isoformat(), "error": entry["error"]}
        report.append(entry)
    POLICIES_PATH.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    for line in recheck_policies():
        print(json.dumps(line))
