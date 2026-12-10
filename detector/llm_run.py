"""Run the facts layer, the rules and the model calls over a list of messages.

One ``Processed`` object per message holds everything later stages need:
deterministic facts, verified model facts, the model's judgement, the plain
baseline (when asked for), and the rule results. The response cache is the
source of truth, so calling ``process`` again costs nothing and returns the
same objects; with ``offline=True`` it refuses to call out at all.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field

from . import judgement as judgement_mod
from . import registry as registry_mod
from . import rules as rules_mod
from .facts import deterministic as det_mod
from .facts import links as links_mod
from .facts import llm_facts as facts_mod
from .llm import base as llm_base
from .paths import artifact


@dataclass
class Item:
    uid: str
    text: str
    sender: dict | None = None
    artifacts: list[dict] | None = None  # frozen link evidence; None when nobody collected any
    brand_search: dict | None = None


@dataclass
class Processed:
    item: Item
    det: det_mod.DeterministicFacts
    facts: facts_mod.LLMFacts
    judgement: judgement_mod.Judgement
    plain: judgement_mod.Judgement | None
    rules: list[rules_mod.RuleResult]
    calls: dict = field(default_factory=dict)  # stage -> {cost_usd, latency_s, usage, cached, stop_reason, error}


def run_tag(llm: llm_base.CachedLLM) -> str:
    return re.sub(r"[^0-9A-Za-z.-]+", "_", f"{llm.provider.name}__{llm.provider.model}")


def train_items(pool: list[dict], uids: set[str] | None = None) -> list[Item]:
    items = []
    for row in pool:
        if uids is not None and row["uid"] not in uids:
            continue
        meta = row.get("meta") or {}
        sender = {"value": meta.get("sender"), "type": meta.get("sender_type")} if meta.get("sender") else None
        items.append(Item(uid=row["uid"], text=row["text"], sender=sender))
    return items


def held_out_items(texts: dict[str, str], *, with_evidence: bool) -> list[Item]:
    """Items for a held-out set. Link evidence exists only for the 283."""

    store = links_mod.default_store() if with_evidence else None
    items = []
    for case_id, text in texts.items():
        context = store.context(case_id) if store else None
        items.append(Item(uid=case_id, text=text,
                          artifacts=list(context.get("url_artifacts") or []) if context is not None else None,
                          brand_search=context.get("brand_search") if context is not None else None))
    return items


def _call_record(response: llm_base.LLMResponse | None) -> dict:
    if response is None:
        return {"error": "not_run"}
    return {"cost_usd": response.cost_usd, "latency_s": response.latency_s, "usage": response.usage,
            "cached": response.cached, "stop_reason": response.stop_reason, "error": response.error}


def process(items: list[Item], llm: llm_base.CachedLLM | None, *, plain: bool = False, judgement: bool = True,
            registry: registry_mod.Registry | None = None, log=print) -> list[Processed]:
    """Facts, model calls and rules for every item. ``llm=None`` skips the model entirely."""

    registry = registry or registry_mod.default()
    dets = [det_mod.extract(item.text, registry, artifacts=item.artifacts, sender=item.sender) for item in items]
    stages: dict[str, list] = {}
    if llm is not None:
        config = llm.config
        requests = {"facts": [facts_mod.build_request(item.text, item.uid, config) for item in items]}
        if judgement:
            requests["judgement"] = [judgement_mod.build_request(det, item.uid, config, item.brand_search)
                                     for item, det in zip(items, dets)]
        if plain:
            requests["plain_baseline"] = [judgement_mod.plain_request(item.text, item.uid, config) for item in items]
        for stage, batch in requests.items():
            started = time.time()
            progress = lambda done, total, spent, stage=stage: log(f"  {stage}: {done}/{total} done, spend so far ${spent:.2f}")
            stages[stage] = llm.run_many(batch, workers=config.get("workers", 6), progress=progress)
            missing = sum(response is None or response.data is None for response in stages[stage])
            log(f"{stage}: {len(batch)} requests in {time.time() - started:.0f}s, {missing} without a usable answer")
    out = []
    for index, (item, det) in enumerate(zip(items, dets)):
        get = lambda stage: stages[stage][index] if stage in stages else None
        facts = facts_mod.from_response(get("facts"), item.text)
        processed = Processed(
            item=item, det=det, facts=facts,
            judgement=judgement_mod.from_response(get("judgement")),
            plain=judgement_mod.from_response(get("plain_baseline")) if plain and llm is not None else None,
            rules=rules_mod.evaluate(det, facts, registry),
            calls={stage: _call_record(responses[index]) for stage, responses in stages.items()},
        )
        out.append(processed)
    return out


def write_audit(processed: list[Processed], tag: str, split: str) -> None:
    """A per-message record of what was extracted and decided, for inspection (gitignored)."""

    path = artifact("runs", tag, f"{split}.jsonl")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for p in processed:
            handle.write(json.dumps({
                "uid": p.item.uid,
                "facts": p.facts.as_dict(), "judgement": p.judgement.as_dict(),
                "plain": p.plain.as_dict() if p.plain else None,
                "rules": [r.as_dict() for r in p.rules],
                "links": [{"url": u.raw, "registered_domain": u.registered_domain, "outcome": l.outcome,
                           "final_registered_domain": l.final_registered_domain} for u, l in zip(p.det.urls, p.det.links)],
                "calls": p.calls,
            }, ensure_ascii=False) + "\n")


def usage_summary(processed: list[Processed]) -> dict:
    """Cost and latency per check, from the recorded calls (cached replays keep their first cost)."""

    summary: dict[str, dict] = {}
    for p in processed:
        for stage, call in p.calls.items():
            block = summary.setdefault(stage, {"calls": 0, "cost_usd": 0.0, "latency_s": [], "errors": 0, "retried_calls": 0})
            block["calls"] += 1
            block["retried_calls"] += bool((call.get("usage") or {}).get("retries"))
            block["cost_usd"] += call.get("cost_usd") or 0.0
            block["errors"] += bool(call.get("error"))
            if call.get("latency_s"):
                block["latency_s"].append(call["latency_s"])
    for block in summary.values():
        latencies = sorted(block.pop("latency_s"))
        block["cost_usd"] = round(block["cost_usd"], 4)
        block["mean_cost_usd"] = round(block["cost_usd"] / block["calls"], 5) if block["calls"] else 0.0
        block["latency_median_s"] = latencies[len(latencies) // 2] if latencies else None
        block["latency_p95_s"] = latencies[int(len(latencies) * 0.95)] if latencies else None
    return summary
