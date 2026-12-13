"""v3.3 on messages already run (development): what following short links changes.

    py -m detector.live.dev --links      no network, no model call: counts the short links
    py -m detector.live.dev --resolve    network: asks the public shorteners where those links point
                                         (add --fresh to ask about every link again, after the resolver has changed)
    py -m detector.live.dev --pairs      paid: pair lookups for the destinations found (--dry first prints the count and estimate)
    py -m detector.live.dev --wikidata   network: asks Wikidata for each named organisation's official websites
    py -m detector.live.dev --score      no network, no model call: v3.3 against v3.2b and v3.1, from stored answers

Three sets, all of them already seen by the design: the first outside test,
the second outside test and the confirmation run's fresh messages. Every
figure this writes (``reports/dev_live.json``) is a development figure.
"""

from __future__ import annotations

import collections
import json
import sys

import numpy as np

from .. import registry as registry_mod
from .. import setkey, stats
from ..dev import sender, v32
from ..external import run as external_run
from ..llm import base as llm_base
from ..llm_run import process
from ..outside2 import run as outside2_run
from ..paths import PACKAGE_ROOT
from ..v3 import bar as bar_mod
from ..v3 import confirm, policy
from .. import psl as psl_mod
from . import check, resolve, wikidata

RESULTS = PACKAGE_ROOT / "reports" / "dev_live.json"
VERIFIED_BELOW = 21
V31, V32B, V33 = "v3.1", "v3.2b, verified under 21% doubt", "v3.3 (v3.2b with short links followed)"
V33W = "v3.3W (short links followed; Wikidata's websites, no model memory)"
V33U = "v3.3U (v3.3 with Wikidata's websites added)"
PAIR_USD = 0.00104  # mean cost of a pair lookup so far
PAIRS_LIMIT_USD = 0.60  # the most the pair lookups of this development step may cost


def log(message: str) -> None:
    print(message, flush=True)


def _quiet(*_args, **_kwargs) -> None:
    return None


def load_sets(llm, registry) -> dict[str, dict]:
    """``{set: {gold, strata, processed}}`` from cached answers only."""

    sources = {"first outside test": external_run.load_records(), "second outside test": outside2_run.load_records(),
               "confirmation run, fresh": [r for r in confirm.load_records() if r["group"] == "fresh"]}
    sets = {}
    for name, records in sources.items():
        processed = process([r["item"] for r in records], llm, plain=False, registry=registry, log=_quiet)
        missing = sum(not (p.facts.available and p.judgement.available) for p in processed)
        if missing > 0.02 * len(processed):
            raise SystemExit(f"{name}: {missing} messages have no cached answer; this step makes no model call on messages")
        sets[name] = {"gold": [r["gold"] for r in records], "strata": [r["stratum"] for r in records], "processed": processed}
    return sets


def links(sets: dict) -> dict:
    out = {}
    for name, block in sets.items():
        groups: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        hosts: collections.Counter = collections.Counter()
        for stratum, p in zip(block["strata"], block["processed"]):
            found = check.short_links([p])
            groups[stratum]["messages"] += 1
            groups[stratum]["with a short link to follow"] += bool(found)
            hosts.update(resolve.normalise(raw).split("/")[2] for raw in found)
        out[name] = {"groups": {g: dict(c) for g, c in sorted(groups.items())}, "shorteners": dict(hosts.most_common())}
    return out


def all_short_links(sets: dict) -> list[str]:
    return [raw for block in sets.values() for raw in check.short_links(block["processed"])]


def stored_lists(sets: dict, registry, offline) -> dict:
    names = v32.all_names(sets)
    requests, _ = v32.lookups(names, registry, offline)
    return v32.cached_lists(names, requests, registry, offline)[0]


def all_pairs(sets: dict, lists: dict, answers: dict) -> dict[tuple[str, str], str]:
    pairs: dict[tuple[str, str], str] = {}
    for block in sets.values():
        for key, name in check.pairs_in(block["processed"], lists, answers).items():
            pairs.setdefault(key, name)
    return pairs


def union(lists: dict, other: dict) -> dict:
    """Each organisation's domains from both sources together."""

    return {key: sender.OrgDomains(org.name, org.source, org.domains | (other[key].domains if key in other else frozenset()))
            for key, org in lists.items()}


def score(sets: dict, lists: dict, pair_answers: dict, answers: dict, bar: int, public_lists: dict | None = None) -> dict:
    yes = frozenset(key for key, value in pair_answers.items() if value == "yes")
    decide = lambda p, state: sender.decide(p, state, clear_below=bar, verified_below=VERIFIED_BELOW)
    out = {}
    for name, block in sets.items():
        processed, gold, strata = block["processed"], np.array(block["gold"]), np.array(block["strata"])
        before = [sender.state_of(p, lists, yes) for p in processed]
        after = [check.state_of(p, lists, yes, answers) for p in processed]
        outcome = {
            V31: np.array([policy.decide(p, None, clear_below=bar).outcome for p in processed]),
            V32B: np.array([decide(p, s[0]) for p, s in zip(processed, before)]),
            V33: np.array([decide(p, s[0]) for p, s in zip(processed, after)]),
        }
        public_state = None
        if public_lists is not None:
            # No model memory at all: the registry and Wikidata give the lists, and no pair lookup counts.
            public_state = np.array([check.state_of(p, public_lists, frozenset(), answers)[0] for p in processed])
            outcome[V33W] = np.array([decide(p, s) for p, s in zip(processed, public_state)])
            both = union(lists, public_lists)
            outcome[V33U] = np.array([decide(p, check.state_of(p, both, yes, answers)[0]) for p in processed])
        cleared = {system: values == policy.LEGITIMATE for system, values in outcome.items()}
        state_before, state_after = np.array([s[0] for s in before]), np.array([s[0] for s in after])
        followed = np.array([bool(check.short_links([p])) for p in processed])
        groups = {}
        for stratum in sorted(set(strata.tolist())):
            mask = strata == stratum
            label = str(gold[mask][0])
            right = (lambda system: cleared[system][mask]) if label == "ham" else (lambda system: ~cleared[system][mask])
            test = stats.mcnemar_exact(right(V33), right(V32B))
            groups[stratum] = {
                "label": label, "messages": int(mask.sum()), "with_a_short_link_to_follow": int((mask & followed).sum()),
                "cleared": {system: int((cleared[system] & mask).sum()) for system in outcome},
                "state_v3.2b": {s: int((mask & (state_before == s)).sum()) for s in sender.STATES},
                "state_v3.3": {s: int((mask & (state_after == s)).sum()) for s in sender.STATES},
                **({"state_v3.3W": {s: int((mask & (public_state == s)).sum()) for s in sender.STATES}} if public_state is not None else {}),
                "state_moves": dict(sorted(collections.Counter(f"{a} -> {b}" for a, b in zip(state_before[mask], state_after[mask])
                                                              if a != b).items())),
                "v3.3_against_v3.2b": {"only_v3.3_right": test["only_a_correct"], "only_v3.2b_right": test["only_b_correct"],
                                       "p_value": test["p_value"]},
            }
        out[name] = groups
    return out


def resolution_summary(sets: dict, answers: dict) -> dict:
    out = {}
    for name, block in sets.items():
        by: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        for stratum, p in zip(block["strata"], block["processed"]):
            for raw in check.short_links([p]):
                by[stratum][answers.get(resolve.normalise(raw), {"outcome": check.NOT_ASKED})["outcome"]] += 1
        out[name] = {g: dict(sorted(c.items())) for g, c in sorted(by.items())}
    return out


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    dry = "--dry" in sys.argv[2:]
    if mode not in ("--links", "--resolve", "--pairs", "--wikidata", "--score"):
        raise SystemExit(__doc__)
    registry = registry_mod.default()
    offline = llm_base.build(offline=True)
    sets = load_sets(offline, registry)
    if mode == "--links":
        print(json.dumps(links(sets), indent=1))
        return
    if mode == "--resolve":
        raws = all_short_links(sets)
        log(f"{len(set(resolve.normalise(r) for r in raws))} different short links; only the shorteners are contacted")
        fresh = "--fresh" in sys.argv[2:]
        answers = resolve.resolve_many(raws, log=log, again=resolve.OUTCOMES if fresh else (resolve.ERROR,))  # a fault is asked again
        print(json.dumps({"outcomes": dict(sorted(collections.Counter(a["outcome"] for a in answers.values()).items())),
                          "by_group": resolution_summary(sets, answers)}, indent=1))
        return
    names = v32.all_names(sets)
    if mode == "--wikidata":
        log(f"{len(names)} organisation names; only www.wikidata.org is contacted, with the name alone")
        found = wikidata.lookup_many(names, log=log)
        public = wikidata.lists_from(names, found, registry, psl_mod.default())
        print(json.dumps({"names": len(names), "answered": sum(wikidata.complete(a) for a in found.values()),
                          "with_an_item": sum(bool(a.get("items")) for a in found.values()),
                          "with_a_website": sum(org.known and org.source == wikidata.SOURCE for org in public.values()),
                          "in_the_registry": sum(org.source == "registry" for org in public.values())}, indent=1))
        return
    answers = resolve.load()
    lists = stored_lists(sets, registry, offline)
    pairs = all_pairs(sets, lists, answers)
    requests, missing = v32.pair_lookups(pairs, offline)
    if mode == "--pairs":
        log(f"{len(pairs)} pairs in all, {len(missing)} not asked yet; estimate ${len(missing) * PAIR_USD:.2f}")
        if dry or not missing:
            return
        setkey.use_stored_key()
        llm = llm_base.build()
        before = llm.meter.spent()
        if before + PAIRS_LIMIT_USD > llm.meter.cap:
            raise SystemExit(f"${llm.meter.cap - before:.2f} is left under the cap; this step may need ${PAIRS_LIMIT_USD:.2f}")
        llm.meter.cap = round(before + PAIRS_LIMIT_USD, 2)  # hold this step to a small amount
        progress = lambda done, total, spent: log(f"  {sender.PAIR_STAGE}: {done}/{total} done, spend so far ${spent:.2f}")
        llm.run_many([requests[key] for key in missing], workers=llm.config.get("workers", 6), progress=progress)
        log(f"pair lookups cost ${llm.meter.spent() - before:.2f}; total ${llm.meter.spent():.2f}")
        return
    if missing:
        raise SystemExit(f"{len(missing)} pair lookups have no stored answer; run --pairs first")
    pair_answers = v32.cached_pairs(requests, offline)
    stored = wikidata.load()
    answered = sum(wikidata.complete(stored.get(key)) for key in names)
    # The public-source variants are scored only when nearly every name has an answer (the same 2% allowance as the model lookups).
    public = wikidata.lists_from(names, stored, registry, psl_mod.default()) if answered >= 0.98 * len(names) else None
    result = {"schema": "detector.dev_live/1", "development_only": True, "clear_below": bar_mod.clear_below(),
              "verified_below": VERIFIED_BELOW, "systems": [V31, V32B, V33] + ([V33W, V33U] if public else []),
              "organisation_lists": {"names": len(names),
                                     "model_or_registry_list": sum(org.known for org in lists.values()),
                                     **({"wikidata_or_registry_list": sum(org.known for org in public.values()),
                                         "wikidata_item_found": sum(bool(stored.get(key, {}).get("items")) for key in names),
                                         "wikidata_without_an_answer": len(names) - answered} if public else {})},
              "short_links": {"different_links": len({resolve.normalise(r) for r in all_short_links(sets)}),
                              "outcomes": dict(sorted(collections.Counter(
                                  answers.get(resolve.normalise(r), {"outcome": check.NOT_ASKED})["outcome"]
                                  for r in {resolve.normalise(x) for x in all_short_links(sets)}).items())),
                              "by_group": resolution_summary(sets, answers),
                              "asked_between_utc": [min((a["asked_utc"] for a in answers.values()), default=None),
                                                    max((a["asked_utc"] for a in answers.values()), default=None)]},
              "pairs": {"asked": len(requests), "answers": dict(sorted(collections.Counter(pair_answers.values()).items()))},
              "sets": score(sets, lists, pair_answers, answers, bar_mod.clear_below(), public)}
    RESULTS.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    for name, groups in result["sets"].items():
        for stratum, block in groups.items():
            extra = f"/{block['cleared'][V33W]}/{block['cleared'][V33U]}" if public else ""
            log(f"{name:26s} {stratum:28s} n={block['messages']:4d} short={block['with_a_short_link_to_follow']:3d} "
                f"cleared {block['cleared'][V31]}/{block['cleared'][V32B]}/{block['cleared'][V33]}{extra}"
                + (f"  verified {block['state_v3.3']['verified']}/{block['state_v3.3W']['verified']}" if public else ""))
    log(f"written {RESULTS}")


if __name__ == "__main__":
    main()
