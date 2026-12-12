"""Could any bar for the model's doubt bring v3.1 to P0's level on the 283? No model call.

    py -m detector.dev.bars

Replays the cached answers of every set scored so far (the 283, the transfer
209, the confirmation run's fresh messages, the external test) under other
bars: one bar for every message, and a separate bar for messages that show a
link with the frozen 6% kept elsewhere.

This reads the held-out labels again (logged). Every number is a development
figure: a bar chosen here is tuned on these messages.

Writes ``reports/dev_bars.json`` (counts only).
"""

from __future__ import annotations

import json

import numpy as np

from .. import llm_run, stats, testsets
from .. import registry as registry_mod
from ..external import run as external_run
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT
from ..v3 import bar as bar_mod
from ..v3 import check, confirm, policy

OUT = PACKAGE_ROOT / "reports" / "dev_bars.json"
REASON = "development check after the external test: other bars for the model's doubt (not a held-out result)"
BARS = (6, 8, 11, 16, 21, 31, 51, None)  # None: no bar, the judgement decides outright
PRIOR = {"phishing": "smishing", "spam": "spam", "legitimate": "ham"}


def _quiet(*_args, **_kwargs) -> None:
    return None


def load_sets(llm, registry) -> dict[str, dict]:
    """``{set: {gold, processed, extra}}`` from cached answers only."""

    sets = {}
    for name, loader, with_evidence in (("test_283", testsets.load_test_labelled, True),
                                        ("transfer_209", testsets.load_transfer_labelled, False)):
        cases = loader(REASON)
        items = llm_run.held_out_items({case.case_id: case.text for case in cases}, with_evidence=with_evidence)
        processed = llm_run.process(items, llm, plain=False, registry=registry, log=_quiet)
        sets[name] = {"gold": [case.label for case in cases], "processed": processed, "cases": cases}
    fresh = [record for record in confirm.load_records() if record["group"] == "fresh"]
    sets["confirmation_fresh"] = {"gold": [record["gold"] for record in fresh],
                                  "processed": llm_run.process([record["item"] for record in fresh], llm, plain=False,
                                                               registry=registry, log=_quiet),
                                  "strata": [record["stratum"] for record in fresh]}
    outside = external_run.load_records()
    sets["external"] = {"gold": [record["gold"] for record in outside],
                        "processed": llm_run.process([record["item"] for record in outside], llm, plain=False,
                                                     registry=registry, log=_quiet),
                        "strata": [record["stratum"] for record in outside]}
    for name, block in sets.items():
        missing = sum(not (p.facts.available and p.judgement.available) for p in block["processed"])
        if missing > 0.02 * len(block["processed"]):
            raise SystemExit(f"{name}: {missing} messages have no cached answer; this check makes no model call")
    return sets


def outcomes_by_bar(processed) -> dict:
    return {bar: np.array([t.outcome for t in check.triage_many(processed, clear_below=bar)]) for bar in BARS}


def counts(gold: np.ndarray, cleared: np.ndarray, mask: np.ndarray | None = None) -> dict:
    mask = np.ones(len(gold), dtype=bool) if mask is None else mask
    cell = lambda label: {"cleared": int((cleared & mask & (gold == label)).sum()), "of": int((mask & (gold == label)).sum())}
    return {"legitimate": cell("ham"), "spam": cell("spam"), "smishing": cell("smishing")}


def binary(gold: np.ndarray, cleared: np.ndarray, mask: np.ndarray) -> dict:
    """Spam and smishing are malicious; anything not cleared is flagged."""

    malicious = (gold != "ham")[mask]
    flagged = ~cleared[mask]
    tp, fp = int((malicious & flagged).sum()), int((~malicious & flagged).sum())
    fn, tn = int((malicious & ~flagged).sum()), int((~malicious & ~flagged).sum())
    precision, recall = (tp / (tp + fp) if tp + fp else 0.0), (tp / (tp + fn) if tp + fn else 0.0)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
            "specificity": tn / (tn + fp) if tn + fp else 0.0,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0}


def analyse(sets: dict) -> dict:
    frozen = bar_mod.clear_below()
    out = {"schema": "detector.dev_bars/1", "development_only": True, "frozen_clear_below": frozen, "sets": {}}
    for name, block in sets.items():
        gold = np.array(block["gold"])
        processed = block["processed"]
        by_bar = outcomes_by_bar(processed)
        has_link = np.array([p.det.has_link for p in processed])
        entry = {"messages": int(len(gold)), "with_a_link": counts(gold, np.ones(len(gold), dtype=bool), has_link),
                 "one_bar": [], "bar_for_messages_with_a_link": []}
        for bar in BARS:
            cleared = by_bar[bar] == policy.LEGITIMATE
            entry["one_bar"].append({"clear_below": bar, **counts(gold, cleared)})
            mixed = np.where(has_link, by_bar[bar], by_bar[frozen]) == policy.LEGITIMATE
            entry["bar_for_messages_with_a_link"].append({"clear_below_with_link": bar, "clear_below_without_link": frozen,
                                                          **counts(gold, mixed)})
        if "cases" in block and any(case.adopted_p0 for case in block["cases"]):
            matched = np.array([case.in_267 for case in block["cases"]])
            entry["matched_267"] = {"messages": int(matched.sum()), "earlier_systems": {}, "one_bar": [],
                                    "bar_for_messages_with_a_link": []}
            earlier = {}
            for system in ("adopted_p0", "adopted_p1"):
                answer = np.array([PRIOR.get(getattr(case, system)) or "none" for case in block["cases"]])
                earlier[system] = answer == "ham"
                entry["matched_267"]["earlier_systems"][system] = {**counts(gold, earlier[system], matched),
                                                                   "binary": binary(gold, earlier[system], matched)}
            right = lambda cleared: (cleared == (gold == "ham"))[matched]  # spam counts as malicious; not cleared counts as flagged
            for bar in BARS:
                cleared = by_bar[bar] == policy.LEGITIMATE
                against = {}
                for system, theirs in earlier.items():
                    test = stats.mcnemar_exact(right(cleared), right(theirs))
                    against[system] = {"only_ours_right": test["only_a_correct"], "only_theirs_right": test["only_b_correct"],
                                       "p_value": test["p_value"]}
                entry["matched_267"]["one_bar"].append({"clear_below": bar, **counts(gold, cleared, matched),
                                                        "binary": binary(gold, cleared, matched), "against": against})
                mixed = np.where(has_link, by_bar[bar], by_bar[frozen]) == policy.LEGITIMATE
                entry["matched_267"]["bar_for_messages_with_a_link"].append({"clear_below_with_link": bar, **counts(gold, mixed, matched)})
        out["sets"][name] = entry
    return out


def training_by_link(llm, registry) -> dict:
    """v3.1's own convention for the bar, applied apart to training messages with and without a link.

    The convention: the lowest bar at which 95% of the legitimate training messages are cleared. Only the
    training subset is read.
    """

    from .. import rules as rules_mod
    from ..pipeline import _subset_rows
    from ..v3 import signals

    rows, chosen = _subset_rows()
    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False, registry=registry, log=_quiet)
    readings = [policy.judgement_label(p) for p in processed]
    doubts = [signals.doubt_percent(p) for p in processed]
    against = [rules_mod.staff_verdict(p.rules)[0] == rules_mod.VERDICT_CONTRADICTS for p in processed]
    labels = np.array([row["label"] for row in rows])
    weights = np.array([entry["weight"] for entry in chosen], dtype=np.float64)
    has_link = np.array([p.det.has_link for p in processed])
    out = {}
    for name, part in (("with a link", has_link), ("without a link", ~has_link)):
        index = np.where(part)[0]
        take = lambda values: [values[i] for i in index]
        gold = labels[index]
        entry = {"messages": counts(gold, np.ones(len(index), dtype=bool)),
                 "bar_by_the_convention": {str(target): bar_mod.choose(take(readings), take(doubts), take(against), gold == "ham", weights[index], target)
                                           for target in (0.90, 0.95, 0.98)},
                 "cleared_by_bar": []}
        for bar in BARS[:-1]:
            entry["cleared_by_bar"].append({"clear_below": bar, **counts(gold, bar_mod.cleared(take(readings), take(doubts), take(against), bar))})
        out[name] = entry
    return out


def main() -> None:
    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    spent = llm.meter.spent()
    result = analyse(load_sets(llm, registry))
    result["training_subset_by_link"] = training_by_link(llm, registry)
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    OUT.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    show = lambda c: f"legit {c['legitimate']['cleared']}/{c['legitimate']['of']}  spam {c['spam']['cleared']}/{c['spam']['of']}  smishing {c['smishing']['cleared']}/{c['smishing']['of']}"
    for name, entry in result["sets"].items():
        print(f"== {name} ({entry['messages']} messages) -- cleared, by one bar")
        for row in entry["one_bar"]:
            print(f"   bar {str(row['clear_below']):>4}: {show(row)}")
        print("   -- bar only for messages with a link (6% elsewhere)")
        for row in entry["bar_for_messages_with_a_link"]:
            print(f"   bar {str(row['clear_below_with_link']):>4}: {show(row)}")
        if "matched_267" in entry:
            m = entry["matched_267"]
            print("   -- matched 267")
            for system, c in m["earlier_systems"].items():
                print(f"   {system}: {show(c)}")
            for row in m["one_bar"]:
                print(f"   bar {str(row['clear_below']):>4}: {show(row)}")
    for name, entry in result["training_subset_by_link"].items():
        print(f"== training subset, {name}: bar by the convention {entry['bar_by_the_convention']}")
        for row in entry["cleared_by_bar"]:
            print(f"   bar {str(row['clear_below']):>4}: {show(row)}")


if __name__ == "__main__":
    main()
