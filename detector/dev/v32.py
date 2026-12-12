"""Score v3.2 (the sender's own domains as evidence) on every set already scored. Development only.

    py -m detector.dev.v32 --dry      count the organisation lookups that are not cached and estimate their cost
    py -m detector.dev.v32 --run      pay for the missing lookups, then score
    py -m detector.dev.v32 --score    score from the cache; no model call

Messages are replayed from cached answers; the only new calls are one lookup
per organisation name (``sender.STAGE``), which sees the name and nothing else.
The held-out labels are read again (logged). Every figure is a development
figure: see ``V32_DESIGN.md``.

Writes ``reports/dev_v32.json`` (counts and rates only).
"""

from __future__ import annotations

import argparse
import collections
import json

import numpy as np

from .. import psl as psl_mod
from .. import registry as registry_mod
from .. import stats
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT, artifact
from ..v3 import bar as bar_mod
from ..v3 import policy, signals
from . import bars, sender

OUT = PACKAGE_ROOT / "reports" / "dev_v32.json"
SYSTEMS = {  # name -> how a verified / elsewhere message that the model read as legitimate is handled
    "v3.1": None,
    "v3.2": {"verified_below": None, "hold_elsewhere": True},
    "v3.2, verified only loosens": {"verified_below": None, "hold_elsewhere": False},
    "v3.2, verified under 21% doubt": {"verified_below": 21, "hold_elsewhere": True},
    "v3.2b": {"pairs": True, "verified_below": None, "hold_elsewhere": True},
    "v3.2b, verified under 21% doubt": {"pairs": True, "verified_below": 21, "hold_elsewhere": True},
    # Post hoc, added after v3.2b's result was seen: the same, with a higher bar for what the check could not settle.
    "post hoc: v3.2b, verified under 21%, the rest under 11%": {"pairs": True, "verified_below": 21, "hold_elsewhere": True, "clear_below": 11},
    "post hoc: v3.2b, verified under 21%, the rest under 16%": {"pairs": True, "verified_below": 21, "hold_elsewhere": True, "clear_below": 16},
}
MALICIOUS = ("spam", "smishing")
PRIOR = bars.PRIOR
DOUBT_BANDS = {"0-5": (0, 6), "6-10": (6, 11), "11-20": (11, 21), "21+": (21, 101)}


def log(message: str) -> None:
    print(message, flush=True)


def all_names(sets: dict) -> dict[str, str]:
    names: dict[str, str] = {}
    for block in sets.values():
        for key, name in sender.names_in(block["processed"]).items():
            names.setdefault(key, name)
    return names


def lookups(names: dict[str, str], registry, llm) -> tuple[dict, list]:
    requests = sender.requests_for(names, registry, llm.config)
    missing = [key for key, r in requests.items()
               if not llm._path(r.stage, llm_base.cache_key(llm.provider.name, llm.provider.model, r)).exists()]
    return requests, missing


def all_pairs(sets: dict, lists: dict) -> dict[tuple[str, str], str]:
    pairs: dict[tuple[str, str], str] = {}
    for block in sets.values():
        for key, name in sender.pairs_in(block["processed"], lists).items():
            pairs.setdefault(key, name)
    return pairs


def pair_lookups(pairs: dict[tuple[str, str], str], llm) -> tuple[dict, list]:
    requests = {key: sender.pair_request(name, key[1], llm.config) for key, name in sorted(pairs.items())}
    missing = [key for key, r in requests.items()
               if not llm._path(r.stage, llm_base.cache_key(llm.provider.name, llm.provider.model, r)).exists()]
    return requests, missing


def cached_pairs(requests: dict, offline) -> dict[tuple[str, str], str]:
    """Every pair's answer from the cache: yes / no / unknown / no answer."""

    keys = list(requests)
    responses = offline.run_many([requests[key] for key in keys], workers=1)
    return {key: sender.pair_answer(response) for key, response in zip(keys, responses)}


def cached_lists(names: dict[str, str], requests: dict, registry, offline) -> tuple[dict, int]:
    """Every organisation's list from the cache. Refuses when the lookups have not been paid for."""

    keys = list(requests)
    responses = dict(zip(keys, offline.run_many([requests[key] for key in keys], workers=1)))
    unanswered = sum(r is None or r.data is None for r in responses.values())
    if unanswered > 0.02 * max(1, len(keys)):
        raise SystemExit(f"{unanswered} of {len(keys)} organisation lookups have no cached answer; run --run first")
    return sender.lists_from(names, responses, registry, psl_mod.default()), int(unanswered)


def binary(gold: np.ndarray, cleared: np.ndarray, mask: np.ndarray) -> dict:
    malicious = np.isin(gold, MALICIOUS) & mask
    legit = (gold == "ham") & mask
    tp, fn = int((malicious & ~cleared).sum()), int((malicious & cleared).sum())
    tn, fp = int((legit & cleared).sum()), int((legit & ~cleared).sum())
    ratio = lambda a, b: (a / b if b else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "specificity": ratio(tn, tn + fp), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "balanced_accuracy": (None if not (tp + fn and tn + fp) else (tp / (tp + fn) + tn / (tn + fp)) / 2)}


def score(sets: dict, lists: dict, answers: dict | None = None) -> dict:
    """``answers`` holds the pair lookups' answers; without them the v3.2b systems are left out."""

    frozen = bar_mod.clear_below()
    yes = frozenset(key for key, answer in (answers or {}).items() if answer == "yes")
    out = {}
    for name, block in sets.items():
        gold, processed = np.array(block["gold"]), block["processed"]
        states = np.array([sender.state_of(p, lists)[0] for p in processed])
        states_b = np.array([sender.state_of(p, lists, yes)[0] for p in processed])
        reasons = collections.Counter(sender.state_of(p, lists)[1] for p in processed)
        everyone = np.ones(len(gold), dtype=bool)
        outcomes = {}
        for system, options in SYSTEMS.items():
            if options is None:
                outcomes[system] = np.array([policy.decide(p, None, clear_below=frozen).outcome for p in processed])
                continue
            options = dict(options)
            bar = options.pop("clear_below", frozen)
            if options.pop("pairs", False):
                if answers is None:
                    continue
                outcomes[system] = np.array([sender.decide(p, s, clear_below=bar, **options) for p, s in zip(processed, states_b)])
            else:
                outcomes[system] = np.array([sender.decide(p, s, clear_below=bar, **options) for p, s in zip(processed, states)])
        entry = {
            "messages": int(len(gold)),
            "state_by_label": {label: {state: int(((gold == label) & (states == state)).sum()) for state in sender.STATES}
                               for label in ("ham", "spam", "smishing")},
            "state_reasons": dict(sorted(reasons.items())),
            "systems": {system: {"by_label": {label: {o: int(((gold == label) & (values == o)).sum()) for o in policy.OUTCOMES}
                                              for label in ("ham", "spam", "smishing")},
                                 "binary": binary(gold, values == policy.LEGITIMATE, everyone)}
                        for system, values in outcomes.items()},
            "verified_and_cleared_by_v3.2": {label: int(((gold == label) & (states == sender.VERIFIED)
                                                         & (outcomes["v3.2"] == policy.LEGITIMATE)).sum())
                                             for label in ("ham", "spam", "smishing")},
            "held_by_elsewhere": {label: int(((gold == label) & (outcomes["v3.1"] == policy.LEGITIMATE)
                                              & (outcomes["v3.2"] == policy.SECOND_LOOK)).sum()) for label in ("ham", "spam", "smishing")},
        }
        read_legit = np.array([policy.judgement_label(p) == "ham" for p in processed])
        doubt = np.array([(-1 if signals.doubt_percent(p) is None else signals.doubt_percent(p)) for p in processed])
        entry["read_as_legitimate_by_state_and_doubt"] = {
            state: {label: {band: int((read_legit & (states == state) & (gold == label) & (doubt >= low) & (doubt < high)).sum())
                            for band, (low, high) in DOUBT_BANDS.items()}
                    for label in ("ham", "spam", "smishing")}
            for state in sender.STATES}
        entry["not_checked_reasons_for_legitimate"] = dict(sorted(collections.Counter(
            sender.state_of(p, lists)[1] for p, g, s in zip(processed, gold, states) if g == "ham" and s == sender.NOT_CHECKED).items()))
        if answers is not None:
            entry["with_pairs"] = {
                "state_by_label": {label: {state: int(((gold == label) & (states_b == state)).sum()) for state in sender.STATES}
                                   for label in ("ham", "spam", "smishing")},
                "pair_answers_by_label": {label: dict(sorted(collections.Counter(
                    answers.get(key, "no answer") for p, g in zip(processed, gold) if g == label
                    for key in sender.pairs_in([p], lists)).items())) for label in ("ham", "spam", "smishing")},
                "verified_by_a_pair_by_label": {label: int(((gold == label) & (states_b == sender.VERIFIED) & (states != sender.VERIFIED)).sum())
                                                for label in ("ham", "spam", "smishing")},
                "verified_and_cleared_by_v3.2b": {label: int(((gold == label) & (states_b == sender.VERIFIED)
                                                              & (outcomes["v3.2b"] == policy.LEGITIMATE)).sum())
                                                  for label in ("ham", "spam", "smishing")},
                "read_as_legitimate_by_state_and_doubt": {
                    state: {label: {band: int((read_legit & (states_b == state) & (gold == label) & (doubt >= low) & (doubt < high)).sum())
                                    for band, (low, high) in DOUBT_BANDS.items()}
                            for label in ("ham", "spam", "smishing")}
                    for state in sender.STATES},
                "not_checked_reasons_for_legitimate": dict(sorted(collections.Counter(
                    sender.state_of(p, lists, yes)[1] for p, g, s in zip(processed, gold, states_b) if g == "ham" and s == sender.NOT_CHECKED).items())),
            }
        right = lambda cleared: np.where(gold == "ham", cleared, ~cleared)
        entry["v3.2_against_v3.1"] = stats.mcnemar_exact(right(outcomes["v3.2"] == policy.LEGITIMATE), right(outcomes["v3.1"] == policy.LEGITIMATE))
        cases = block.get("cases")
        if cases and any(case.adopted_p0 for case in cases):
            matched = np.array([case.in_267 for case in cases])
            earlier = {system: np.array([PRIOR.get(getattr(case, system)) or "none" for case in cases]) for system in ("adopted_p0", "adopted_p1")}
            block267 = {"messages": int(matched.sum()),
                        "systems": {**{system: binary(gold, answer == "ham", matched) for system, answer in earlier.items()},
                                    **{system: binary(gold, values == policy.LEGITIMATE, matched) for system, values in outcomes.items()}},
                        "paired": {}}
            for ours in ("v3.1", "v3.2", "v3.2b"):
                if ours not in outcomes:
                    continue
                for theirs, answer in earlier.items():
                    test = stats.mcnemar_exact(right(outcomes[ours] == policy.LEGITIMATE)[matched], right(answer == "ham")[matched])
                    block267["paired"][f"{ours} against {theirs}"] = {"only_ours_right": test["only_a_correct"],
                                                                      "only_theirs_right": test["only_b_correct"], "p_value": test["p_value"]}
            entry["matched_267"] = block267
        out[name] = entry
    return out


def run(mode: str) -> dict:
    registry = registry_mod.default()
    offline = llm_base.build(offline=True)
    sets = bars.load_sets(offline, registry)
    names = all_names(sets)
    requests, missing = lookups(names, registry, offline)
    spend = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    judgement = spend["by_stage"]["judgement"]
    per_call = judgement["cost_usd"] / judgement["calls"]
    if mode == "dry":
        out = {"organisation_names": len(names), "in_the_frozen_registry": len(names) - len(requests), "lookups": len(requests),
               "lookups_to_pay": len(missing), "estimated_usd": round(len(missing) * per_call, 2),
               "upper_bound_usd": round(sum(llm_base.worst_case_cost(requests[k], offline.config["price_per_mtok"]) for k in missing), 2),
               "spent_usd": spend["spent_usd"], "cap_usd": offline.config["spend_cap_usd"]}
        if not missing:
            lists, _ = cached_lists(names, requests, registry, offline)
            pair_requests, pairs_missing = pair_lookups(all_pairs(sets, lists), offline)
            org_cost = spend["by_stage"].get(sender.STAGE, {})
            per_pair = org_cost["cost_usd"] / org_cost["calls"] if org_cost.get("calls") else per_call
            out.update({"pairs": len(pair_requests), "pairs_to_pay": len(pairs_missing), "pairs_estimated_usd": round(len(pairs_missing) * per_pair, 2),
                        "pairs_upper_bound_usd": round(sum(llm_base.worst_case_cost(pair_requests[k], offline.config["price_per_mtok"])
                                                           for k in pairs_missing), 2)})
        return out

    def pay(stage: str, todo: list) -> None:
        from .. import setkey

        setkey.use_stored_key()
        llm = llm_base.build()
        log(f"model: {llm.provider.name} / {llm.provider.model}; {len(todo)} {stage} lookups to pay; spend so far ${llm.meter.spent():.2f}")
        llm.run_many(todo, workers=llm.config.get("workers", 6),
                     progress=lambda done, total, spent: log(f"  {stage}: {done}/{total} done, spend so far ${spent:.2f}"))

    if mode == "run" and missing:
        pay(sender.STAGE, [requests[key] for key in missing])
        offline = llm_base.build(offline=True)
    keys = list(requests)
    lists, unanswered = cached_lists(names, requests, registry, offline)
    pair_requests, pairs_missing = pair_lookups(all_pairs(sets, lists), offline)
    if mode == "run" and pairs_missing:
        pay(sender.PAIR_STAGE, [pair_requests[key] for key in pairs_missing])
        offline = llm_base.build(offline=True)
        pairs_missing = pair_lookups(all_pairs(sets, lists), offline)[1]
    answers = None
    if len(pairs_missing) <= 0.02 * max(1, len(pair_requests)):
        answers = cached_pairs(pair_requests, offline)
    else:
        log(f"{len(pairs_missing)} of {len(pair_requests)} pair lookups are not cached; v3.2b is left out (run --run)")
    after = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    result = {"schema": "detector.dev_v32/1", "development_only": True, "frozen_clear_below": bar_mod.clear_below(),
              "organisations": {"names": len(names), "from_the_frozen_registry": sum(o.source == "registry" for o in lists.values()),
                                "looked_up": len(keys), "lookups_without_an_answer": int(unanswered),
                                "with_a_list": sum(o.known for o in lists.values()),
                                "domains_per_list_median": float(np.median([len(o.domains) for o in lists.values() if o.known] or [0]))},
              "lookup_cost_usd": round(after["by_stage"].get(sender.STAGE, {}).get("cost_usd", 0.0), 4),
              "pairs": None if answers is None else {"looked_up": len(answers), "answers": dict(sorted(collections.Counter(answers.values()).items())),
                                                     "cost_usd": round(after["by_stage"].get(sender.PAIR_STAGE, {}).get("cost_usd", 0.0), 4)},
              "spend_total_usd": after["spent_usd"], "sets": score(sets, lists, answers)}
    OUT.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return result


def _print(result: dict) -> None:
    log(f"organisations: {result['organisations']}; lookup cost ${result['lookup_cost_usd']:.2f}; total spend ${result['spend_total_usd']:.2f}")
    log(f"pairs: {result['pairs']}")
    for name, entry in result["sets"].items():
        log(f"== {name} ({entry['messages']} messages)  state by label: {entry['state_by_label']}")
        if "with_pairs" in entry:
            log(f"   with pairs: state {entry['with_pairs']['state_by_label']}")
            log(f"   pair answers by label: {entry['with_pairs']['pair_answers_by_label']}; verified by a pair: {entry['with_pairs']['verified_by_a_pair_by_label']}")
        for system, block in entry["systems"].items():
            b = block["binary"]
            log(f"   {system:34s} legit cleared {b['tn']}/{b['tn'] + b['fp']}  malicious cleared {b['fn']}/{b['tp'] + b['fn']}"
                f"  (spam {block['by_label']['spam']['legitimate']}, smishing {block['by_label']['smishing']['legitimate']})")
        if "matched_267" in entry:
            log("   -- matched 267")
            for system, b in entry["matched_267"]["systems"].items():
                log(f"   {system:34s} TP/FP/FN/TN {b['tp']}/{b['fp']}/{b['fn']}/{b['tn']}  precision {b['precision']:.3f} recall {b['recall']:.3f}"
                    f" specificity {b['specificity']:.3f} F1 {b['f1']:.3f}")
            for pair, row in entry["matched_267"]["paired"].items():
                log(f"   {pair}: only ours right {row['only_ours_right']}, only theirs right {row['only_theirs_right']}, p = {row['p_value']:.4f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--dry", "--run", "--score"):
        mode.add_argument(flag, action="store_true")
    args = parser.parse_args()
    if args.dry:
        print(json.dumps(run("dry"), indent=1))
    else:
        _print(run("run" if args.run else "score"))
        log(f"written {OUT}")


if __name__ == "__main__":
    main()
