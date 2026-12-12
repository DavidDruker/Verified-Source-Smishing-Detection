"""The second outside test: v3.1 and v3.2b on messages neither has seen, one paid pass, pass marks fixed beforehand.

    py -m detector.outside2.run --dry        build every request offline, count what is not cached, estimate the cost
    py -m detector.outside2.run --rehearse   the whole path with the free stand-in model (checks the code only)
    py -m detector.outside2.run --run        the paid pass; refuses unless the freeze is intact; runs once
    py -m detector.outside2.run --analyse    redo the analysis from the cache; no model call

The messages (``build``), the systems and the pass marks (``CLAIMS`` below) are
fixed in ``PLAN.md`` and hashed in ``FREEZE_OUTSIDE2.json``. v3.1 is the code and
the bar frozen in ``v3/FREEZE_V31.json``. v3.2b is the rule in ``dev/sender.py``,
which the freeze of this test hashes; nothing in either is changed here.

Every message is scored from its text alone: no sender, no link evidence. The
two lookups of v3.2b see an organisation's name (and one domain), never a message.

Writes ``reports/outside2_test.json`` (counts and rates only, no message text).
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import time

import numpy as np

from .. import judgement as judgement_mod
from .. import llm_run
from .. import psl as psl_mod
from .. import registry as registry_mod
from .. import stats
from ..dev import sender
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT, artifact
from ..v3 import bar as bar_mod
from ..v3 import confirm, policy, signals
from . import build as build_mod
from . import freeze as freeze_mod

RESULTS = PACKAGE_ROOT / "reports" / "outside2_test.json"
BASE = "v3.1"
PRIMARY = "v3.2b, verified under 21% doubt"  # the version under test
RULES = {  # what the sender check may do to a message the model read as legitimate (dev/V32_DESIGN.md)
    PRIMARY: {"pairs": True, "verified_below": 21},
    "v3.2b": {"pairs": True, "verified_below": None},
    "v3.2": {"pairs": False, "verified_below": None},
}
ALONE = "judgement alone"
SYSTEMS = (BASE, *RULES, ALONE)
LEGIT, SMISHING, SPAM = build_mod.LEGIT, build_mod.SMISHING, build_mod.SPAM
APPROVED_USD = 5.20  # this run's limit; enforced by lowering the spend cap for its duration
MARGIN_USD = 0.60  # the meter sets aside the worst case of the calls in flight, so the estimate must stay this far under the limit
LOOKUPS_PER_MESSAGE_USD = 0.001  # allowance for the lookups, whose number is not known before the facts are read
MAX_LOOKUPS_UNANSWERED = 0.02
DOUBT_BANDS = {"0-5": (0, 6), "6-10": (6, 11), "11-20": (11, 21), "21+": (21, 101)}

# The pass marks. Fixed before the file was downloaded; ``PLAN.md`` gives the reason for each number.
# "v3.2b" in a mark means the version under test (``PRIMARY``).
CLAIMS = (
    ("F1", "Clears more legitimate notices than v3.1", "on the new legitimate messages, v3.2b clears more that v3.1 does not than the "
                                                       "reverse (exact McNemar, p < 0.05)"),
    ("F2", "The gain is not trivial", "v3.2b's cleared share of the new legitimate messages is at least 5 points above v3.1's"),
    ("F3", "Safe on smishing with readable links", "v3.2b clears at most 3% of the gateway smishing"),
    ("F4", "No less safe than v3.1 on smishing", "v3.2b's cleared share of the gateway smishing is at most 1 point above v3.1's"),
    ("F5", "Spam with links is not cleared", "v3.2b clears at most 10% of the spam with links"),
    ("F6", "No less safe than v3.1 on spam", "v3.2b's cleared share of the spam is at most 2 points above v3.1's"),
    ("F7", "The check does not vouch for smishing", "the sender check calls at most 1% of the gateway smishing verified"),
    ("F8", "The outcome is stable", "asked twice, v3.2b gives the same outcome for at least 90% of the repeated messages"),
)
HEADLINE = ("F1", "F3", "F4", "F5", "F6")  # all of these must be met to say the check clears more at no cost in safety

log = confirm.log
_rate = confirm._rate


def load_records() -> list[dict]:
    return [{"uid": row["uid"], "group": "outside2", "stratum": row["stratum"], "source": row["source"], "weight": 1.0,
             "repeat": bool(row.get("repeat")), "gold": row["gold"], "in_pool": False,
             "item": llm_run.Item(uid=row["uid"], text=row["text"])} for row in build_mod.load()]


def lookups(processed: list[llm_run.Processed], llm: llm_base.CachedLLM, registry) -> tuple[dict, dict, dict]:
    """v3.2b's two lookups for these messages: one per organisation name, then one per (organisation, domain) pair."""

    workers = 1 if llm.offline else llm.config.get("workers", 6)
    progress = lambda stage: (lambda done, total, spent: log(f"  {stage}: {done}/{total} done, spend so far ${spent:.2f}"))
    names = sender.names_in(processed)
    requests = sender.requests_for(names, registry, llm.config)
    keys = list(requests)
    responses = dict(zip(keys, llm.run_many([requests[key] for key in keys], workers=workers, progress=progress(sender.STAGE))))
    lists = sender.lists_from(names, responses, registry, psl_mod.default())
    pairs = sender.pairs_in(processed, lists)
    pair_requests = {key: sender.pair_request(name, key[1], llm.config) for key, name in sorted(pairs.items())}
    pair_keys = list(pair_requests)
    pair_responses = llm.run_many([pair_requests[key] for key in pair_keys], workers=workers, progress=progress(sender.PAIR_STAGE))
    answers = {key: sender.pair_answer(response) for key, response in zip(pair_keys, pair_responses)}
    cost = lambda values: round(sum((r.cost_usd or 0.0) for r in values if r is not None), 4)
    block = {"organisation_names": len(names), "from_the_frozen_registry": len(names) - len(keys), "looked_up": len(keys),
             "lookups_without_an_answer": int(sum(r is None or r.data is None for r in responses.values())),
             "with_a_list": int(sum(o.known for o in lists.values())),
             "pairs_looked_up": len(pair_keys), "pairs_without_an_answer": int(sum(a == "no answer" for a in answers.values())),
             "pair_answers": dict(sorted(collections.Counter(answers.values()).items())),
             "cost_usd": {sender.STAGE: cost(responses.values()), sender.PAIR_STAGE: cost(pair_responses)}}
    return lists, answers, block


def binary(gold: np.ndarray, cleared: np.ndarray) -> dict:
    """Malicious (spam or smishing) is the positive class; "cleared" is the negative answer."""

    malicious, legit = gold != "ham", gold == "ham"
    tp, fn = int((malicious & ~cleared).sum()), int((malicious & cleared).sum())
    tn, fp = int((legit & cleared).sum()), int((legit & ~cleared).sum())
    ratio = lambda a, b: (a / b if b else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "specificity": ratio(tn, tn + fp), "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def outcomes(processed, lists: dict, answers: dict, bar: int) -> tuple[dict, dict]:
    """Every system's outcome for every message, and the sender check's state with and without the pair lookups."""

    yes = frozenset(key for key, answer in answers.items() if answer == "yes")
    state = {False: [sender.state_of(p, lists) for p in processed], True: [sender.state_of(p, lists, yes) for p in processed]}
    out = {BASE: np.array([policy.decide(p, None, clear_below=bar).outcome for p in processed]),
           ALONE: np.array([policy.decide(p, None).outcome for p in processed])}
    for system, rule in RULES.items():
        out[system] = np.array([sender.decide(p, s[0], clear_below=bar, verified_below=rule["verified_below"])
                                for p, s in zip(processed, state[rule["pairs"]])])
    return out, state


def analyse(records, processed, repeats, lists: dict, answers: dict, bar: int) -> dict:
    """Everything the plan asks for, from answers already obtained. Pure: no model call, no file written."""

    outcome, state = outcomes(processed, lists, answers, bar)
    gold = np.array([record["gold"] for record in records])
    stratum = np.array([record["stratum"] for record in records])
    strata = sorted(set(stratum.tolist()))
    reading = np.array([policy.judgement_label(p) or "no answer" for p in processed])
    cleared = {system: values == policy.LEGITIMATE for system, values in outcome.items()}
    plain = np.array([s[0] for s in state[False]])
    paired_state = np.array([s[0] for s in state[True]])

    def block(mask) -> dict:
        n = int(mask.sum())
        share = lambda system, value: _rate((outcome[system][mask] == value).sum(), n)
        return {"rows": n, "read_as": dict(sorted(collections.Counter(reading[mask].tolist()).items())),
                "systems": {system: {"outcomes": {o: int((outcome[system][mask] == o).sum()) for o in policy.OUTCOMES},
                                     "cleared": share(system, policy.LEGITIMATE), "second_look": share(system, policy.SECOND_LOOK),
                                     "labelled_spam": share(system, policy.SPAM), "labelled_smishing": share(system, policy.SMISHING)}
                            for system in SYSTEMS}}

    by_stratum = {name: {"label": str(gold[stratum == name][0]), **block(stratum == name)} for name in strata}

    # Each version against v3.1 on the same messages. "Right" is cleared for a legitimate message, not cleared for a malicious one.
    paired = {}
    for name in strata:
        mask = stratum == name
        right = (lambda system: cleared[system][mask]) if gold[mask][0] == "ham" else (lambda system: ~cleared[system][mask])
        paired[name] = {}
        for system in RULES:
            test = stats.mcnemar_exact(right(system), right(BASE))
            paired[name][system] = {"rows": int(mask.sum()), "only_this_right": test["only_a_correct"],
                                    "only_v3.1_right": test["only_b_correct"], "p_value": test["p_value"]}

    count = lambda values, mask: {s: int((mask & (values == s)).sum()) for s in sender.STATES}
    check = {
        "state_by_stratum": {name: count(paired_state, stratum == name) for name in strata},
        "state_without_pairs_by_stratum": {name: count(plain, stratum == name) for name in strata},
        "verified_by_a_pair": {name: int(((stratum == name) & (paired_state == sender.VERIFIED) & (plain != sender.VERIFIED)).sum())
                               for name in strata},
        "verified_and_cleared": {name: int(((stratum == name) & (paired_state == sender.VERIFIED) & cleared[PRIMARY]).sum())
                                 for name in strata},
        "held_because_elsewhere": {name: int(((stratum == name) & cleared[BASE] & ~cleared[PRIMARY]).sum()) for name in strata},
        "pair_answers_by_stratum": {name: dict(sorted(collections.Counter(
            answers.get(key, "no answer") for p, inside in zip(processed, stratum == name) if inside
            for key in sender.pairs_in([p], lists)).items())) for name in strata},
        "not_checked_reasons_for_legitimate": dict(sorted(collections.Counter(
            s[1] for s, g in zip(state[True], gold) if g == "ham" and s[0] == sender.NOT_CHECKED).items())),
    }

    # The model's doubt on messages it read as legitimate, by what the sender check found.
    doubts = np.array([signals.doubt_percent(p) if signals.doubt_percent(p) is not None else -1 for p in processed])
    read_ok = reading == "ham"
    doubt = {name: {s: {band: int(((stratum == name) & read_ok & (paired_state == s) & (doubts >= low) & (doubts < high)).sum())
                        for band, (low, high) in DOUBT_BANDS.items()} for s in sender.STATES} for name in strata}

    # Asked twice: does the outcome change? The sender check reads the facts, which are not asked again, so its state stays.
    same = {BASE: 0, PRIMARY: 0}
    same_reading = both = 0
    flips: collections.Counter = collections.Counter()
    for i, response in sorted(repeats.items()):
        again, before = judgement_mod.from_response(response), processed[i].judgement
        if not (before.available and again.available):
            continue
        both += 1
        twin = dataclasses.replace(processed[i], judgement=again)
        second = {BASE: policy.decide(twin, None, clear_below=bar).outcome,
                  PRIMARY: sender.decide(twin, state[True][i][0], clear_below=bar, verified_below=RULES[PRIMARY]["verified_below"])}
        same_reading += before.label == again.label
        for system in same:
            same[system] += second[system] == outcome[system][i]
        if second[PRIMARY] != outcome[PRIMARY][i]:
            flips[" <-> ".join(sorted((str(outcome[PRIMARY][i]), second[PRIMARY])))] += 1
    stability = {"asked_twice": len(repeats), "both_answered": both, "same_reading": _rate(same_reading, both),
                 "same_outcome": {system: _rate(k, both) for system, k in same.items()}, "changes": dict(sorted(flips.items()))}

    # The pass marks, decided on counts so that no rounding can tip one.
    n = {name: int((stratum == name).sum()) for name in (LEGIT, SMISHING, SPAM)}
    k = {system: {name: int((cleared[system] & (stratum == name)).sum()) for name in n} for system in (BASE, PRIMARY)}
    more = {name: k[PRIMARY][name] - k[BASE][name] for name in n}
    part = lambda a, b: (a / b if b else None)
    legit_pair = paired.get(LEGIT, {}).get(PRIMARY)
    verified_smishing = int(((stratum == SMISHING) & (paired_state == sender.VERIFIED)).sum())
    observed = {
        "F1": legit_pair["p_value"] if legit_pair else None,
        "F2": part(more[LEGIT], n[LEGIT]), "F3": part(k[PRIMARY][SMISHING], n[SMISHING]), "F4": part(more[SMISHING], n[SMISHING]),
        "F5": part(k[PRIMARY][SPAM], n[SPAM]), "F6": part(more[SPAM], n[SPAM]), "F7": part(verified_smishing, n[SMISHING]),
        "F8": part(same[PRIMARY], both),
    }
    met = {
        "F1": lambda: legit_pair["p_value"] < 0.05 and legit_pair["only_this_right"] > legit_pair["only_v3.1_right"],
        "F2": lambda: 100 * more[LEGIT] >= 5 * n[LEGIT], "F3": lambda: 100 * k[PRIMARY][SMISHING] <= 3 * n[SMISHING],
        "F4": lambda: 100 * more[SMISHING] <= n[SMISHING], "F5": lambda: 100 * k[PRIMARY][SPAM] <= 10 * n[SPAM],
        "F6": lambda: 100 * more[SPAM] <= 2 * n[SPAM], "F7": lambda: 100 * verified_smishing <= n[SMISHING],
        "F8": lambda: 100 * same[PRIMARY] >= 90 * both,
    }
    claims = [{"id": key, "name": name, "pass_mark": mark, "observed": observed[key],
               "met": bool(met[key]()) if observed[key] is not None else None} for key, name, mark in CLAIMS]
    verdict = {c["id"]: c["met"] for c in claims}
    headline = None if any(verdict[key] is None for key in HEADLINE) else all(verdict[key] for key in HEADLINE)

    unanswered = {"facts": int(sum(not p.facts.available for p in processed)),
                  "judgement": int(sum(not p.judgement.available for p in processed))}
    return {"clear_below": bar, "verified_below": RULES[PRIMARY]["verified_below"], "messages": int(len(records)),
            "complete": bool(max(unanswered.values()) <= confirm.MAX_UNANSWERED * len(processed)),
            "claims": claims, "claims_met": sum(bool(c["met"]) for c in claims), "claims_total": len(claims),
            "headline_marks": list(HEADLINE), "more_cleared_at_no_cost_in_safety": headline,
            "by_stratum": by_stratum, "against_v3.1": paired, "binary": {system: binary(gold, cleared[system]) for system in SYSTEMS},
            "sender_check": check, "doubt_of_messages_read_as_legitimate": doubt, "stability": stability,
            "without_a_usable_answer": unanswered}


def execute(llm: llm_base.CachedLLM, *, run_block: dict | None = None):
    registry = registry_mod.default()
    records = load_records()
    processed, repeats = confirm.answers(records, llm, registry)
    lists, answers, lookup_block = lookups(processed, llm, registry)
    results = {"schema": "detector.outside2_test/1", "run_tag": llm_run.run_tag(llm), "systems": list(SYSTEMS), "under_test": PRIMARY,
               **analyse(records, processed, repeats, lists, answers, bar_mod.clear_below()),
               "lookups": lookup_block, "cost": confirm._costs(processed, repeats)}
    lost = max(lookup_block["lookups_without_an_answer"] / max(1, lookup_block["looked_up"]),
               lookup_block["pairs_without_an_answer"] / max(1, lookup_block["pairs_looked_up"]))
    results["complete"] = bool(results["complete"] and lost <= MAX_LOOKUPS_UNANSWERED)
    if run_block is not None:
        results["run"] = run_block
    return results, processed


def dry() -> dict:
    """Count the calls that are not cached yet and estimate what they cost. Nothing is sent."""

    records = load_records()
    estimate = confirm.dry(records)
    estimate["lookups_allowance_usd"] = round(len(records) * LOOKUPS_PER_MESSAGE_USD, 2)
    estimate["estimated_with_lookups_usd"] = round(estimate["estimated_usd"] + estimate["lookups_allowance_usd"], 2)
    estimate["approved_usd"], estimate["must_stay_under_usd"] = APPROVED_USD, round(APPROVED_USD - MARGIN_USD, 2)
    estimate["room_under_the_cap_usd"] = round(estimate["cap_usd"] - estimate["spent_usd"], 2)
    estimate["would_start"] = bool(estimate["estimated_with_lookups_usd"] <= APPROVED_USD - MARGIN_USD
                                   and APPROVED_USD <= estimate["room_under_the_cap_usd"])
    return estimate


def run_paid() -> dict:
    problems = freeze_mod.verify()
    if problems:
        raise SystemExit("the second-outside-test freeze does not verify, so nothing is run:\n  " + "\n  ".join(problems))
    if RESULTS.exists() and json.loads(RESULTS.read_text(encoding="utf-8")).get("complete", True):
        raise SystemExit(f"{RESULTS.name} already exists: the test is run once. Use --analyse to recompute from the cache.")
    first = artifact("external_full", "run_start.json")
    if not first.exists():
        estimate = dry()
        if not estimate["would_start"]:
            raise SystemExit(f"estimated cost ${estimate['estimated_with_lookups_usd']:.2f} does not fit: it must stay under "
                             f"${estimate['must_stay_under_usd']:.2f}, with ${estimate['room_under_the_cap_usd']:.2f} left under the cap; "
                             "nothing is run")
    from .. import setkey

    setkey.use_stored_key()
    llm = llm_base.build()
    # Spend is counted from the first start of this run, so that a resumed run cannot pass the approved amount either.
    if not first.exists():
        spend = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
        first.write_text(json.dumps({"spent_usd": spend["spent_usd"], "paid_calls": spend["paid_calls"],
                                     "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}), encoding="utf-8")
    before = json.loads(first.read_text(encoding="utf-8"))
    llm.meter.cap = min(llm.meter.cap, round(before["spent_usd"] + APPROVED_USD, 2))  # hold this run to what was approved
    log(f"model: {llm.provider.name} / {llm.provider.model}; spend before this run ${before['spent_usd']:.2f}; it may reach ${llm.meter.cap:.2f}")
    results, processed = execute(llm)
    after = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    results["run"] = {"started_utc": before["started_utc"], "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "paid_calls": after["paid_calls"] - before["paid_calls"],
                      "spend_usd": round(after["spent_usd"] - before["spent_usd"], 4), "approved_usd": APPROVED_USD,
                      "spend_total_usd": after["spent_usd"], "cap_usd": llm.config["spend_cap_usd"],
                      "freeze": json.loads(freeze_mod.PATH.read_text(encoding="utf-8")).get("frozen_at_utc")}
    llm_run.write_audit(processed, llm_run.run_tag(llm), "outside2_test")
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return results


def analyse_again() -> dict:
    if not RESULTS.exists():
        raise SystemExit("there is no result yet; --analyse only recomputes one from the cache")
    stored = json.loads(RESULTS.read_text(encoding="utf-8"))
    llm = llm_base.build(offline=True)
    spent = llm.meter.spent()
    results, _ = execute(llm, run_block=stored.get("run"))
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return results


def rehearse() -> dict:
    """The whole path with the free stand-in model. Checks that the code runs; its numbers mean nothing and are not shown."""

    results, _ = execute(llm_base.build(fake=True))
    artifact("external_full", "rehearsal.json").write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    return {"messages": results["messages"], "claims_evaluated": sum(c["met"] is not None for c in results["claims"]),
            "strata": {name: block["rows"] for name, block in results["by_stratum"].items()},
            "asked_twice": results["stability"]["asked_twice"], "without_a_usable_answer": results["without_a_usable_answer"],
            "organisation_names": results["lookups"]["organisation_names"], "pairs": results["lookups"]["pairs_looked_up"]}


def _print(results: dict) -> None:
    for claim in results["claims"]:
        verdict = "n/a" if claim["met"] is None else ("met" if claim["met"] else "NOT met")
        value = "n/a" if claim["observed"] is None else f"{claim['observed']:.4f}"
        log(f"  {claim['id']} {verdict:8s} observed {value}  ({claim['pass_mark']})")
    log(f"pass marks met: {results['claims_met']} of {results['claims_total']}; "
        f"more cleared at no cost in safety: {results['more_cleared_at_no_cost_in_safety']}")
    if not results.get("complete", True):
        log(f"INCOMPLETE: messages without a usable answer {results['without_a_usable_answer']}; lookups {results['lookups']}; "
            "run --run again to retry only what is missing")
    for name, block in results["by_stratum"].items():
        cells = "  ".join(f"{system}: {s['cleared']['rows']}/{s['second_look']['rows']}" for system, s in block["systems"].items())
        log(f"  {name:22s} n={block['rows']:4d}  cleared/second look  {cells}")
    log(f"  sender check, state by group: {results['sender_check']['state_by_stratum']}")
    log(f"  lookups: {results['lookups']}")
    if "run" in results:
        log(f"paid calls {results['run']['paid_calls']}, spend ${results['run']['spend_usd']:.2f}, total ${results['run']['spend_total_usd']:.2f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry", action="store_true")
    mode.add_argument("--rehearse", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--analyse", action="store_true")
    args = parser.parse_args()
    if args.dry:
        print(json.dumps(dry(), indent=1))
    elif args.rehearse:
        print(json.dumps(rehearse(), indent=1))
    else:
        results = run_paid() if args.run else analyse_again()
        _print(results)
        log(f"written {RESULTS}")


if __name__ == "__main__":
    main()
