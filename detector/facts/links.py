"""What happened when a link was followed: one typed outcome per link.

No link is followed here. The outcomes are read from evidence that was collected
once, earlier, and frozen (the earlier study's ``case_result.json`` files).
That evidence exists only for the held-out 283 messages; for every other
message each link has the outcome ``not_collected``, and every consumer of
these facts has to treat that as "unknown", never as "bad".

Outcomes
    working             the chain ended in a 2xx page
    http_5xx_live_host  the host answered with a server error
    http_404            the host answered "not found"
    http_4xx_other      the host answered another client error (403, 410, 429...)
    dns_dead            the name did not resolve
    no_chain            no response chain was recorded for another reason
    not_collected       nobody tried
"""

from __future__ import annotations

import functools
import hashlib
import glob
import json
import os
from dataclasses import asdict, dataclass, field

from .. import psl as psl_mod
from ..paths import root
from ..registry import Registry
from ..textnorm import canonical
from . import urls as urls_mod

OUTCOMES = ("working", "http_5xx_live_host", "http_404", "http_4xx_other", "dns_dead", "no_chain", "not_collected")
EVIDENCE_GLOB = ("smishx_full_replication", "live_runs", "**", "case_result.json")
ABSENT = ("", "non", "none", "null")


@dataclass
class LinkEvidence:
    original_url: str
    outcome: str = "not_collected"
    terminal_status: int | None = None
    chain: list[dict] = field(default_factory=list)  # [{"status_code": int, "url": str}]
    final_url: str = ""
    final_host: str = ""
    final_registered_domain: str | None = None
    final_owner: str = ""
    final_owner_kind: str = ""
    final_known: bool = False  # True when a response chain was recorded, so the end point was seen
    final_lookalikes: list[dict] = field(default_factory=list)  # look-alike findings for the end point
    limitations: list[str] = field(default_factory=list)
    page_text: str = ""
    page_summary: str = ""
    screenshot_description: str = ""
    whois_text: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _present(value) -> str:
    return "" if value is None or str(value).strip().lower() in ABSENT else str(value)


def classify(artifact: dict) -> tuple[str, int | None]:
    """Outcome and terminal HTTP status of one collected link."""

    chain = artifact.get("redirect_chain") or []
    limitations = " | ".join(artifact.get("limitations") or []).lower()
    if not chain:
        return ("dns_dead" if "dns resolution failed" in limitations else "no_chain"), None
    status = chain[-1].get("status_code")
    if not isinstance(status, int):
        return "no_chain", None
    if 200 <= status < 300:
        return "working", status
    if status >= 500:
        return "http_5xx_live_host", status
    if status == 404:
        return "http_404", status
    if 400 <= status < 500:
        return "http_4xx_other", status
    return "no_chain", status  # a chain that stopped on a redirect never reached a page


def from_artifact(artifact: dict, registry: Registry, suffix_list: psl_mod.PublicSuffixList) -> LinkEvidence:
    outcome, status = classify(artifact)
    chain = [{"status_code": hop.get("status_code"), "url": hop.get("url", "")} for hop in artifact.get("redirect_chain") or []]
    evidence = LinkEvidence(
        original_url=artifact.get("original_url", ""), outcome=outcome, terminal_status=status, chain=chain,
        limitations=list(artifact.get("limitations") or []),
        page_text=_present(artifact.get("html_text")), page_summary=_present(artifact.get("html_summary")),
        screenshot_description=_present(artifact.get("screenshot_description")),
        whois_text=_present(artifact.get("whois_text")),
    )
    if chain:
        evidence.final_known = True
        evidence.final_url = chain[-1]["url"] or _present(artifact.get("final_url"))
        host = evidence.final_url.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]
        evidence.final_host = psl_mod.to_ascii(host) if host else ""
        if evidence.final_host and "." in evidence.final_host:
            evidence.final_registered_domain = suffix_list.registered_domain(evidence.final_host)
            owner, kind = registry.owner_of(evidence.final_registered_domain)
            if owner:
                evidence.final_owner, evidence.final_owner_kind = owner.canonical_name, kind
            parsed = urls_mod.parse(evidence.final_url, -1, registry, suffix_list, explicit=True)
            if parsed:
                evidence.final_lookalikes = [asdict(hit) for hit in parsed.lookalikes]
    return evidence


class EvidenceStore:
    """Frozen link evidence, looked up by the canonical form of the message text."""

    def __init__(self, by_case: dict[str, dict]):
        self.by_case = by_case  # case id -> context dict

    def context(self, case_id: str) -> dict | None:
        return self.by_case.get(case_id)

    def url_artifacts(self, case_id: str) -> list[dict] | None:
        context = self.context(case_id)
        return None if context is None else list(context.get("url_artifacts") or [])

    def digest(self) -> dict:
        """Count and SHA-256 of the evidence the detector can read (link artifacts and search results)."""

        h = hashlib.sha256()
        for case_id in sorted(self.by_case):
            used = {key: self.by_case[case_id].get(key) for key in ("url_artifacts", "brand_search")}
            h.update(case_id.encode("utf-8"))
            h.update(json.dumps(used, sort_keys=True, ensure_ascii=False).encode("utf-8"))
        return {"cases": len(self.by_case), "sha256": h.hexdigest()}


@functools.lru_cache(maxsize=1)
def default_store() -> EvidenceStore:
    pattern = os.path.join(root("ARCH"), *EVIDENCE_GLOB)
    by_case: dict[str, dict] = {}
    for path in sorted(glob.glob(pattern, recursive=True)):
        with open(path, encoding="utf-8") as handle:
            result = json.load(handle)["result"]
        # Later runs repeat a few cases; the first recorded snapshot is kept, as in the earlier study.
        by_case.setdefault(result["neutral_case_id"], result["shared_snapshot"]["context"])
    return EvidenceStore(by_case)


def _same_url(a: str, b: str) -> bool:
    norm = lambda url: canonical(url).rstrip("/").split("://", 1)[-1].removeprefix("www.")
    return norm(a) == norm(b)


def match_evidence(written_url: str, artifacts: list[dict] | None, registry: Registry,
                   suffix_list: psl_mod.PublicSuffixList) -> LinkEvidence:
    """Evidence for one link as written in the message, or a ``not_collected`` record."""

    for artifact in artifacts or []:
        if _same_url(written_url, artifact.get("original_url", "")) or _same_url(written_url, artifact.get("normalized_url", "")):
            return from_artifact(artifact, registry, suffix_list)
    return LinkEvidence(original_url=written_url)
