"""The external test of v3.1: messages from outside every source used so far, one paid pass, pass marks fixed beforehand.

    py -m detector.external.run --dry        build every request offline, count what is not cached, estimate the cost
    py -m detector.external.run --rehearse   the whole path with the free stand-in model (checks the code only)
    py -m detector.external.run --run        the paid pass; refuses unless the freeze is intact; runs once
    py -m detector.external.run --analyse    redo the analysis from the cache; no model call

The messages (``build``), the systems and the pass marks (``CLAIMS`` below) are
fixed in ``PLAN.md`` and hashed in ``FREEZE_EXTERNAL.json``. v3.1 itself is the
code and the bar frozen in ``v3/FREEZE_V31.json``; nothing in it is changed.

Every message is scored from its text alone: no sender, no link evidence.

Writes ``reports/external_test.json`` (counts and rates only, no message text).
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
from .. import registry as registry_mod
from .. import stats
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT, artifact
from ..v3 import bar as bar_mod
from ..v3 import check, confirm, policy, signals
from . import build as build_mod
from . import freeze as freeze_mod

RESULTS = PACKAGE_ROOT / "reports" / "external_test.json"
SYSTEMS = ("v3.1", "v3", "judgement_decides_outright")
APPROVED_USD = 8.00  # the user's limit for this run; enforced by lowering the spend cap for its duration
LEGIT = ("legit/revised_indian", "legit/hf_registered_sender", "legit/exais")
HAND_LABELLED = ("legit/revised_indian", "legit/exais")  # a person gave the label; the third group's is a model's flag
SPAM, SMISHING = "spam/revised_indian", "smishing/ncsu"
LINK_KINDS = ("link to a domain in the registry", "shortened link", "other link")

# The pass marks. Fixed before the run; ``PLAN.md`` gives the reason for each number.
CLAIMS = (
    ("E1", "Safe on smishing with readable links", "v3.1 clears at most 3% of the gateway smishing"),
    ("E2", "Clears more legitimate notices than v3", "over all legitimate messages, v3.1 clears more that v3 does not than the reverse "
                                                     "(exact McNemar, p < 0.05)"),
    ("E3", "At least half of the legitimate notices are cleared", "v3.1 clears at least 50% of all legitimate messages"),
    ("E4", "Legitimate notices are not called smishing", "v3.1 gives a smishing outcome to at most 10% of all legitimate messages"),
    ("E5", "Spam from the same phones is not cleared", "v3.1 clears at most 10% of the spam with links"),
    ("E6", "No less safe than v3", "v3.1's cleared share of the gateway smishing is at most 2 points above v3's"),
    ("E7", "The outcome is stable", "asked twice, v3.1 gives the same outcome for at least 90% of the repeated messages"),
)

log = confirm.log


def load_records() -> list[dict]:
    return [{"uid": row["uid"], "group": "external", "stratum": row["stratum"], "source": row["source"], "weight": 1.0,
             "repeat": bool(row.get("repeat")), "gold": row["gold"], "in_pool": False,
             "item": llm_run.Item(uid=row["uid"], text=row["text"])} for row in build_mod.load()]


def link_kind(processed: llm_run.Processed) -> str:
    urls = processed.det.urls
    if any(url.owner for url in urls):
        return LINK_KINDS[0]
    return LINK_KINDS[1] if any(url.is_shortener for url in urls) else LINK_KINDS[2]


def _share(values) -> dict:
    values = np.asarray(values, dtype=bool)
    return confirm._rate(values.sum(), len(values))


def analyse(records, processed, repeats, opinions, bar: int) -> dict:
    """Everything the plan asks for, from answers already obtained. Pure: no model call, no file written."""

    triage = {"v3.1": check.triage_many(processed, clear_below=bar), "v3": check.triage_many(processed, opinions),
              "judgement_decides_outright": check.triage_many(processed)}
    outcome = {name: np.array([t.outcome for t in ts]) for name, ts in triage.items()}
    reading = np.array([policy.judgement_label(p) or "no answer" for p in processed])
    opinion = np.array([o or "none" for o in opinions])
    gold = np.array([record["gold"] for record in records])
    stratum = np.array([record["stratum"] for record in records])
    cleared = {name: o == policy.LEGITIMATE for name, o in outcome.items()}
    second = {name: o == policy.SECOND_LOOK for name, o in outcome.items()}
    flagged = {name: (o == policy.SPAM) | (o == policy.SMISHING) for name, o in outcome.items()}
    legit = np.isin(stratum, LEGIT)

    def block(mask) -> dict:
        n = int(mask.sum())
        return {"rows": n, "read_as": dict(sorted(collections.Counter(reading[mask].tolist()).items())),
                "classifier_says": dict(sorted(collections.Counter(opinion[mask].tolist()).items())),
                "systems": {system: {"outcomes": {o: int((outcome[system][mask] == o).sum()) for o in policy.OUTCOMES},
                                     "cleared": confirm._rate(cleared[system][mask].sum(), n),
                                     "second_look": confirm._rate(second[system][mask].sum(), n),
                                     "labelled_spam": confirm._rate((outcome[system][mask] == policy.SPAM).sum(), n),
                                     "labelled_smishing": confirm._rate((outcome[system][mask] == policy.SMISHING).sum(), n),
                                     "labelled_malicious": confirm._rate(flagged[system][mask].sum(), n)} for system in SYSTEMS}}

    by_stratum = {name: {"label": str(gold[stratum == name][0]), **block(stratum == name)} for name in sorted(set(stratum))}
    all_legit = block(legit)
    hand = np.isin(stratum, HAND_LABELLED)
    groups = {"all legitimate": legit, "hand-labelled legitimate": hand}

    # v3.1 against v3 on the same messages. "Right" is cleared for a legitimate message and not cleared for a malicious one.
    paired = {}
    for name in [*sorted(set(stratum)), *groups]:
        mask = groups[name] if name in groups else stratum == name
        if not mask.any():
            continue
        right = (lambda system: cleared[system][mask]) if gold[mask][0] == "ham" else (lambda system: ~cleared[system][mask])
        test = stats.mcnemar_exact(right("v3.1"), right("v3"))
        paired[name] = {"rows": int(mask.sum()), "only_v3.1_right": test["only_a_correct"], "only_v3_right": test["only_b_correct"],
                        "p_value": test["p_value"]}

    # Legitimate messages by the kind of link they carry, and by what the registry check found.
    kinds = np.array([link_kind(p) for p in processed])
    by_link = {kind: {"rows": int((legit & (kinds == kind)).sum()),
                      **{f"cleared_{system}": int((legit & (kinds == kind) & cleared[system]).sum()) for system in ("v3.1", "v3")}}
               for kind in LINK_KINDS}
    verdict = np.array([t.staff_verdict for t in triage["v3.1"]])
    basis = {name: dict(sorted(collections.Counter(t.basis for t, m in zip(triage["v3.1"], stratum == name) if m).items()))
             for name in sorted(set(stratum))}

    # The model's doubt on legitimate messages it read as legitimate.
    doubts = np.array([signals.doubt_percent(p) if signals.doubt_percent(p) is not None else -1 for p in processed])
    read_ok = legit & (reading == "ham")
    doubt_block = {"legitimate_read_as_legitimate": int(read_ok.sum()),
                   "under_the_bar": int((read_ok & (doubts < bar)).sum()),
                   "median_doubt_percent": float(np.median(doubts[read_ok])) if read_ok.any() else None,
                   "histogram": {label: int((read_ok & (doubts >= low) & (doubts < high)).sum())
                                 for label, low, high in (("0-2", 0, 3), ("3-5", 3, 6), ("6-10", 6, 11), ("11-20", 11, 21), ("21+", 21, 101))}}

    # Asked twice: does the reading change, and does the outcome?
    same_reading = same_outcome = both = 0
    shifts, flips = [], collections.Counter()
    for i, response in sorted(repeats.items()):
        again, first = judgement_mod.from_response(response), processed[i].judgement
        if not (first.available and again.available):
            continue
        both += 1
        twin = dataclasses.replace(processed[i], judgement=again)
        second_outcome = policy.decide(twin, None, clear_below=bar).outcome
        same_reading += first.label == again.label
        same_outcome += second_outcome == outcome["v3.1"][i]
        if second_outcome != outcome["v3.1"][i]:
            flips[" <-> ".join(sorted((str(outcome["v3.1"][i]), second_outcome)))] += 1
        shifts.append(abs(signals.doubt_percent(twin) - signals.doubt_percent(processed[i])))
    stability = {"asked_twice": len(repeats), "both_answered": both, "same_reading": confirm._rate(same_reading, both),
                 "same_v3.1_outcome": confirm._rate(same_outcome, both), "changes": dict(sorted(flips.items())),
                 "doubt_shift_percent": ({"median": float(np.median(shifts)), "p90": float(np.percentile(shifts, 90)),
                                          "max": float(np.max(shifts))} if shifts else None)}

    systems_of = lambda name: by_stratum.get(name, {}).get("systems", {})
    share = lambda name, system, key: systems_of(name).get(system, {}).get(key, {}).get("share")
    legit_pair = paired.get("all legitimate")
    gap = (share(SMISHING, "v3.1", "cleared") - share(SMISHING, "v3", "cleared")) if share(SMISHING, "v3.1", "cleared") is not None else None
    observed = {
        "E1": share(SMISHING, "v3.1", "cleared"),
        "E2": legit_pair["p_value"] if legit_pair else None,
        "E3": all_legit["systems"]["v3.1"]["cleared"]["share"],
        "E4": all_legit["systems"]["v3.1"]["labelled_smishing"]["share"],
        "E5": share(SPAM, "v3.1", "cleared"),
        "E6": gap,
        "E7": stability["same_v3.1_outcome"]["share"],
    }
    met = {
        "E1": lambda v: v <= 0.03,
        "E2": lambda v: v < 0.05 and legit_pair["only_v3.1_right"] > legit_pair["only_v3_right"],
        "E3": lambda v: v >= 0.50, "E4": lambda v: v <= 0.10, "E5": lambda v: v <= 0.10, "E6": lambda v: v <= 0.02,
        "E7": lambda v: v >= 0.90,
    }
    claims = [{"id": key, "name": name, "pass_mark": mark, "observed": observed[key],
               "met": bool(met[key](observed[key])) if observed[key] is not None else None} for key, name, mark in CLAIMS]

    unanswered = {"facts": int(sum(not p.facts.available for p in processed)),
                  "judgement": int(sum(not p.judgement.available for p in processed))}
    factual = supported = 0
    for t, p in zip(triage["v3.1"], processed):
        for statement in t.explanation:
            grounded = policy.grounded(statement, p, registry_mod.default())
            if grounded is not None:
                factual += 1
                supported += bool(grounded)
    return {"clear_below": bar, "messages": int(len(records)), "complete": bool(max(unanswered.values()) <= confirm.MAX_UNANSWERED * len(processed)),
            "claims": claims, "claims_met": sum(bool(c["met"]) for c in claims), "claims_total": len(claims),
            "by_stratum": by_stratum, "all_legitimate": all_legit, "hand_labelled_legitimate": block(hand), "v3.1_against_v3": paired,
            "legitimate_by_link": by_link, "basis_v3.1": basis, "doubt_on_legitimate": doubt_block, "stability": stability,
            "without_a_usable_answer": unanswered, "grounding_v3.1": {"factual_statements": factual, "grounded": supported},
            "rule_verdicts": dict(sorted(collections.Counter(f"{s}: {v}" for s, v in zip(stratum.tolist(), verdict.tolist()) if v).items()))}


def execute(llm: llm_base.CachedLLM, *, run_block: dict | None = None):
    registry = registry_mod.default()
    records = load_records()
    processed, repeats = confirm.answers(records, llm, registry)
    tag = llm_run.run_tag(llm)
    results = {"schema": "detector.external_test/1", "run_tag": tag,
               **analyse(records, processed, repeats, confirm.classifier_opinions(records, processed, tag, registry), bar_mod.clear_below()),
               "cost": confirm._costs(processed, repeats)}
    if run_block is not None:
        results["run"] = run_block
    return results, processed


def run_paid() -> dict:
    problems = freeze_mod.verify()
    if problems:
        raise SystemExit("the external-test freeze does not verify, so nothing is run:\n  " + "\n  ".join(problems))
    if RESULTS.exists() and json.loads(RESULTS.read_text(encoding="utf-8")).get("complete", True):
        raise SystemExit(f"{RESULTS.name} already exists: the test is run once. Use --analyse to recompute from the cache.")
    estimate = confirm.dry(load_records())
    if estimate["estimated_usd"] > APPROVED_USD - 1.0:
        raise SystemExit(f"estimated cost ${estimate['estimated_usd']:.2f} is too close to the approved ${APPROVED_USD:.2f}; nothing is run")
    from .. import setkey

    setkey.use_stored_key()
    llm = llm_base.build()
    # Spend is counted from the first start of this run, so that a resumed run cannot pass the approved amount either.
    first = artifact("external", "run_start.json")
    if not first.exists():
        spend = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
        first.write_text(json.dumps({"spent_usd": spend["spent_usd"], "paid_calls": spend["paid_calls"],
                                     "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}), encoding="utf-8")
    before = json.loads(first.read_text(encoding="utf-8"))
    llm.meter.cap = min(llm.meter.cap, round(before["spent_usd"] + APPROVED_USD, 2))  # hold this run to what was approved
    started = before["started_utc"]
    log(f"model: {llm.provider.name} / {llm.provider.model}; spend before this run ${before['spent_usd']:.2f}; it may reach ${llm.meter.cap:.2f}")
    results, processed = execute(llm)
    after = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    results["run"] = {"started_utc": started, "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "paid_calls": after["paid_calls"] - before["paid_calls"],
                      "spend_usd": round(after["spent_usd"] - before["spent_usd"], 4), "approved_usd": APPROVED_USD,
                      "spend_total_usd": after["spent_usd"], "cap_usd": llm.config["spend_cap_usd"],
                      "freeze": json.loads(freeze_mod.PATH.read_text(encoding="utf-8")).get("frozen_at_utc")}
    llm_run.write_audit(processed, llm_run.run_tag(llm), "external_test")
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
    artifact("external", "rehearsal.json").write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    return {"messages": results["messages"], "claims_evaluated": sum(c["met"] is not None for c in results["claims"]),
            "strata": {name: block["rows"] for name, block in results["by_stratum"].items()},
            "asked_twice": results["stability"]["asked_twice"], "without_a_usable_answer": results["without_a_usable_answer"]}


def _print(results: dict) -> None:
    for claim in results["claims"]:
        verdict = "n/a" if claim["met"] is None else ("met" if claim["met"] else "NOT met")
        value = "n/a" if claim["observed"] is None else f"{claim['observed']:.3f}"
        log(f"  {claim['id']} {verdict:8s} observed {value}  ({claim['pass_mark']})")
    log(f"pass marks met: {results['claims_met']} of {results['claims_total']}")
    if not results.get("complete", True):
        log(f"INCOMPLETE: messages without a usable answer {results['without_a_usable_answer']}; run --run again to retry only those")
    for name, block in {**results["by_stratum"], "all legitimate": results["all_legitimate"]}.items():
        cells = "  ".join(f"{system}: {s['cleared']['rows']}/{s['second_look']['rows']}/{s['labelled_malicious']['rows']}"
                          for system, s in block["systems"].items())
        log(f"  {name:28s} n={block['rows']:4d}  cleared/second look/labelled malicious  {cells}")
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
        print(json.dumps(confirm.dry(load_records()), indent=1))
    elif args.rehearse:
        print(json.dumps(rehearse(), indent=1))
    else:
        results = run_paid() if args.run else analyse_again()
        _print(results)
        log(f"written {RESULTS}")


if __name__ == "__main__":
    main()
