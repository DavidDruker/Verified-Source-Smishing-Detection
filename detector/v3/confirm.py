"""The v3.1 confirmation run: fresh messages, one paid pass, pass marks fixed beforehand.

    py -m detector.v3.confirm --dry        build every request offline, count what is not cached, estimate the cost
    py -m detector.v3.confirm --rehearse   the whole path with the free stand-in model (checks the code, says nothing about v3.1)
    py -m detector.v3.confirm --run        the paid pass; refuses unless the v3.1 freeze is intact; runs once
    py -m detector.v3.confirm --analyse    redo the analysis from the cache; no model call

What is run is fixed in ``CONFIRMATION_PLAN.md`` and hashed in
``FREEZE_V31.json``: the messages (``fresh``), the bar (``bar``), the three
systems compared and the pass marks (``CLAIMS`` below).

Three systems score the same messages:

- ``v3.1``: the judgement decides; a message read as legitimate is cleared only when the model's doubt is under the bar.
- ``v3``: the text classifier is the second opinion. For pool rows its TF-IDF input is the out-of-fold score, so the
  classifier has not seen the row it scores.
- ``judgement_decides_outright``: no second opinion at all.

The paid pass makes two calls per message (facts, judgement) and asks the
judgement a second time for a fixed sample, to measure how much an outcome
changes between two identical requests.

Writes ``reports/v31_confirmation.json`` (counts and rates only, no message text).
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import time

import numpy as np

from .. import combiner as combiner_mod
from .. import features as features_mod
from .. import judgement as judgement_mod
from .. import llm_run
from .. import registry as registry_mod
from .. import stats
from ..corpus import load_pool
from ..facts import deterministic as det_mod
from ..facts import llm_facts as facts_mod
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT, artifact
from . import bar as bar_mod
from . import check, fresh, freeze_v31, investigate, policy, signals

RESULTS = PACKAGE_ROOT / "reports" / "v31_confirmation.json"
REPEAT_STAGE = "judgement_repeat"  # same request as the judgement, cached under another name so it is asked again
SYSTEMS = ("v3.1", "v3", "judgement_decides_outright")
BOOTSTRAP, SEED = 2000, 20261210
MAX_UNANSWERED = 0.01  # above this share of messages without a usable answer, the run is reported as incomplete
LEGIT_STRATA = ("ham/link", "ham/smishx", "ham/other")
INTACT = "smishing/core"
IMC25_STRATA = ("smishing/imc25", "spam/imc25")

# The pass marks. Fixed before the run; ``CONFIRMATION_PLAN.md`` gives the reason for each number.
CLAIMS = (
    ("C1", "Safety where the text is intact", "v3.1 clears at most 3% of fresh smishing from the sources with intact text"),
    ("C2", "Legitimate messages are cleared", "v3.1 clears at least 90% of fresh legitimate messages (weighted)"),
    ("C3", "Legitimate messages are not labelled malicious", "v3.1 labels at most 2% of fresh legitimate messages spam or smishing (weighted)"),
    ("C4", "The queue stays short outside IMC25", "v3.1 sends at most 10% of fresh messages outside IMC25 to second look (weighted)"),
    ("C5", "The misreading of IMC25 repeats", "the model reads between 35% and 51% of fresh IMC25 smishing as legitimate"),
    ("C6", "Those messages show nothing in their text", "at least 65% of the fresh IMC25 smishing read as legitimate has no pressure, prize or risky ask"),
    ("C7", "The model doubts the labels a reviewer doubted", "the model agrees with the source label on at most half of the reviewer-dropped candidates, "
                                                           "and less often than on the kept ones (Fisher's exact test, p < 0.01)"),
    ("C8", "The outcome is stable", "asked twice, v3.1 gives the same outcome for at least 90% of the repeated messages"),
)


def log(message: str) -> None:
    print(message, flush=True)


def load_records() -> list[dict]:
    """The sample with its items and labels, in the order of the sample file."""

    pool = {row["uid"]: row for row in load_pool()}
    records = []
    for entry in fresh.load():
        row = pool.get(entry["uid"])
        if row is not None:
            item, gold = llm_run.train_items([row])[0], row["label"]
        else:
            item, gold = llm_run.Item(uid=entry["uid"], text=entry["text"]), entry["source_label"]
        records.append({"uid": entry["uid"], "group": entry["group"], "stratum": entry["stratum"], "weight": float(entry["weight"]),
                        "repeat": bool(entry.get("repeat")), "gold": gold, "in_pool": row is not None, "item": item})
    return records


def repeat_requests(records: list[dict], registry, config: dict) -> tuple[list[int], list[llm_base.LLMRequest]]:
    index = [i for i, record in enumerate(records) if record["repeat"]]
    requests = []
    for i in index:
        item = records[i]["item"]
        det = det_mod.extract(item.text, registry, artifacts=item.artifacts, sender=item.sender)
        requests.append(dataclasses.replace(judgement_mod.build_request(det, item.uid, config, item.brand_search), stage=REPEAT_STAGE))
    return index, requests


def dry(records: list[dict]) -> dict:
    """Count the calls that are not cached yet and estimate what they cost. Nothing is sent."""

    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    config = llm.config
    by_stage = {"facts": [], "judgement": []}
    for record in records:
        item = record["item"]
        det = det_mod.extract(item.text, registry, artifacts=item.artifacts, sender=item.sender)
        by_stage["facts"].append(facts_mod.build_request(item.text, item.uid, config))
        by_stage["judgement"].append(judgement_mod.build_request(det, item.uid, config, item.brand_search))
    by_stage[REPEAT_STAGE] = repeat_requests(records, registry, config)[1]
    spent = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    mean = {stage: block["cost_usd"] / block["calls"] for stage, block in spent["by_stage"].items() if block["calls"]}
    mean[REPEAT_STAGE] = mean.get(REPEAT_STAGE, mean["judgement"])
    out = {"messages": len(records), "stages": {}}
    for stage, requests in by_stage.items():
        missing = [r for r in requests if not llm._path(r.stage, llm_base.cache_key(llm.provider.name, llm.provider.model, r)).exists()]
        out["stages"][stage] = {"requests": len(requests), "to_pay": len(missing), "estimated_usd": round(len(missing) * mean[stage], 2),
                                "upper_bound_usd": round(sum(llm_base.worst_case_cost(r, config["price_per_mtok"]) for r in missing), 2)}
    out["calls_to_pay"] = sum(s["to_pay"] for s in out["stages"].values())
    out["estimated_usd"] = round(sum(s["estimated_usd"] for s in out["stages"].values()), 2)
    out["spent_usd"], out["cap_usd"] = llm.meter.spent(), llm.meter.cap
    out["estimated_total_after_usd"] = round(out["spent_usd"] + out["estimated_usd"], 2)
    return out


def answers(records: list[dict], llm: llm_base.CachedLLM, registry) -> tuple[list[llm_run.Processed], dict[int, llm_base.LLMResponse | None]]:
    """Facts and judgement for every message, and the repeated judgement for the repeat sample."""

    processed = llm_run.process([record["item"] for record in records], llm, plain=False, registry=registry, log=log)
    index, requests = repeat_requests(records, registry, llm.config)
    progress = lambda done, total, spent: log(f"  {REPEAT_STAGE}: {done}/{total} done, spend so far ${spent:.2f}")
    responses = llm.run_many(requests, workers=llm.config.get("workers", 6), progress=progress)
    return processed, dict(zip(index, responses))


def classifier_opinions(records: list[dict], processed: list[llm_run.Processed], tag: str, registry) -> list[str]:
    """v3's second opinion. Pool rows get their out-of-fold TF-IDF score; rows outside the pool were never trained on."""

    from ..models import tfidf

    bundle = combiner_mod.load(tag, check.SECOND_OPINION_VARIANT)
    thresholds = combiner_mod.load_summary(tag)[check.SECOND_OPINION_VARIANT]["thresholds"][0]
    logp = tfidf.load_final(bundle["base_variant"])([record["item"].text for record in records])
    inside = [i for i, record in enumerate(records) if record["in_pool"]]
    if inside:
        logp[inside] = features_mod.oof_scores("tfidf", bundle["base_variant"], [records[i]["uid"] for i in inside])
    X = features_mod.matrix(processed, logp, np.zeros_like(logp), registry)
    return check.labels_from_proba(combiner_mod.predict(bundle, X), thresholds)


def _rate(k, n) -> dict:
    k, n = int(k), int(n)
    return {"rows": k, "of": n, "share": (k / n if n else None), "ci95": stats.wilson(k, n)}


def _weighted(flag, strata, weight, mask) -> dict:
    """A weighted share over several strata, with a bootstrap interval that resamples inside each stratum."""

    flag, weight, strata = np.asarray(flag, dtype=bool), np.asarray(weight, dtype=np.float64), np.asarray(strata)
    index = np.where(mask)[0]
    if not len(index):
        return {"share": None, "ci95": None, "rows": 0}
    share = lambda pick: float(weight[pick][flag[pick]].sum() / weight[pick].sum())
    groups = [index[strata[index] == name] for name in sorted(set(strata[index]))]
    rng = np.random.default_rng(SEED)
    draws = [share(np.concatenate([rng.choice(group, size=len(group), replace=True) for group in groups])) for _ in range(BOOTSTRAP)]
    low, high = np.percentile(draws, [2.5, 97.5])
    return {"share": share(index), "ci95": [float(low), float(high)], "rows": int(len(index)), "flagged_rows": int(flag[index].sum())}


def _kept_agreement() -> tuple[int, int]:
    """On the transfer set's malicious half (the candidates the reviewer kept): how often the model's reading is the source label."""

    agree = total = 0
    with open(artifact("evaluation", "transfer_209_predictions.jsonl"), encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            if record["gold"] != "ham":
                total += 1
                agree += record["systems"]["llm_judgement_alone"] == record["gold"]
    return agree, total


def analyse(records, processed, repeats, opinions, bar: int) -> dict:
    """Everything the plan asks for, from answers already obtained. Pure: no model call, no file written."""

    from scipy.stats import fisher_exact

    triage = {"v3.1": check.triage_many(processed, clear_below=bar), "v3": check.triage_many(processed, opinions),
              "judgement_decides_outright": check.triage_many(processed)}
    outcome = {name: np.array([t.outcome for t in ts]) for name, ts in triage.items()}
    reading = np.array([policy.judgement_label(p) or "no answer" for p in processed])
    gold = np.array([record["gold"] for record in records])
    stratum = np.array([record["stratum"] for record in records])
    weight = np.array([record["weight"] for record in records])
    is_fresh = np.array([record["group"] == "fresh" for record in records])
    cleared = {name: o == policy.LEGITIMATE for name, o in outcome.items()}
    second = {name: o == policy.SECOND_LOOK for name, o in outcome.items()}
    flagged = {name: (o == policy.SPAM) | (o == policy.SMISHING) for name, o in outcome.items()}

    by_stratum = {}
    for name in sorted(set(stratum[is_fresh])):
        mask = is_fresh & (stratum == name)
        n = int(mask.sum())
        by_stratum[name] = {
            "rows": n, "weight": float(weight[mask][0]), "label": str(gold[mask][0]),
            "read_as": dict(sorted(collections.Counter(reading[mask].tolist()).items())),
            "systems": {system: {"outcomes": {o: int((outcome[system][mask] == o).sum()) for o in policy.OUTCOMES},
                                 "cleared": _rate(cleared[system][mask].sum(), n), "second_look": _rate(second[system][mask].sum(), n),
                                 "labelled_malicious": _rate(flagged[system][mask].sum(), n)} for system in SYSTEMS},
        }

    legit = is_fresh & np.isin(stratum, LEGIT_STRATA)
    outside = is_fresh & ~np.isin(stratum, IMC25_STRATA)
    imc_malicious = is_fresh & np.isin(stratum, IMC25_STRATA)
    weighted = {system: {
        "legitimate_cleared": _weighted(cleared[system], stratum, weight, legit),
        "legitimate_second_look": _weighted(second[system], stratum, weight, legit),
        "legitimate_labelled_malicious": _weighted(flagged[system], stratum, weight, legit),
        "second_look_outside_imc25": _weighted(second[system], stratum, weight, outside),
        "imc25_malicious_cleared": _weighted(cleared[system], stratum, weight, imc_malicious),
        "imc25_malicious_second_look": _weighted(second[system], stratum, weight, imc_malicious),
        "second_look_all_fresh": _weighted(second[system], stratum, weight, is_fresh),
    } for system in SYSTEMS}

    # v3.1 against v3 on the same messages. "Right" is cleared for a legitimate message and not cleared for a malicious one.
    paired = {}
    for name in [*sorted(set(stratum[is_fresh])), "all legitimate"]:
        mask = legit if name == "all legitimate" else is_fresh & (stratum == name)
        right = (lambda system: cleared[system][mask]) if gold[mask][0] == "ham" else (lambda system: ~cleared[system][mask])
        test = stats.mcnemar_exact(right("v3.1"), right("v3"))
        paired[name] = {"rows": int(mask.sum()), "only_v3.1_right": test["only_a_correct"], "only_v3_right": test["only_b_correct"],
                        "p_value": test["p_value"]}

    # IMC25 smishing: what the text offers, how the model read it, and what each system cleared.
    imc = is_fresh & (stratum == "smishing/imc25")
    kinds = np.array([signals.evidence_kind(p) for p in processed])
    read_legit = reading == "ham"
    by_kind = {kind: {"rows": int((imc & (kinds == kind)).sum()), "read_as_legitimate": int((imc & (kinds == kind) & read_legit).sum()),
                      "cleared_v3.1": int((imc & (kinds == kind) & cleared["v3.1"]).sum()),
                      "cleared_v3": int((imc & (kinds == kind) & cleared["v3"]).sum())} for kind in signals.EVIDENCE_KINDS}
    nothing = np.isin(kinds, signals.NOTHING_TO_HOLD)
    misread = imc & read_legit
    imc_block = {"rows": int(imc.sum()), "read_as_legitimate": _rate(misread.sum(), imc.sum()),
                 "read_as_legitimate_with_nothing_to_hold": _rate((misread & nothing).sum(), misread.sum()),
                 "cleared_v3.1_with_nothing_to_hold": _rate((imc & cleared["v3.1"] & nothing).sum(), (imc & cleared["v3.1"]).sum()),
                 "by_what_the_text_offers": by_kind}

    # The reviewer-dropped candidates: the model's reading against the source's label.
    dropped = np.array([record["group"] == "reviewer_dropped" for record in records])
    table = collections.Counter(zip(gold[dropped].tolist(), reading[dropped].tolist()))
    agree, total = int((gold[dropped] == reading[dropped]).sum()), int(dropped.sum())
    kept_agree, kept_total = _kept_agreement()
    reviewer = {"rows": total, "model_agrees_with_source_label": _rate(agree, total),
                "source_label_then_model_reading": {f"{a} -> {b}": n for (a, b), n in sorted(table.items())},
                "kept_malicious": _rate(kept_agree, kept_total),
                "fisher_exact_p": float(fisher_exact([[agree, total - agree], [kept_agree, kept_total - kept_agree]])[1]) if total else None,
                "v3.1_outcomes": {o: int((outcome["v3.1"][dropped] == o).sum()) for o in policy.OUTCOMES}}

    # Asked twice: does the reading change, and does the outcome?
    same_reading = same_outcome = both = 0
    shifts, flips = [], collections.Counter()
    for i, response in sorted(repeats.items()):
        again = judgement_mod.from_response(response)
        first = processed[i].judgement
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
    stability = {"asked_twice": len(repeats), "both_answered": both, "same_reading": _rate(same_reading, both),
                 "same_v3.1_outcome": _rate(same_outcome, both), "changes": dict(sorted(flips.items())),
                 "doubt_shift_percent": ({"median": float(np.median(shifts)), "p90": float(np.percentile(shifts, 90)),
                                          "max": float(np.max(shifts))} if shifts else None)}

    core = by_stratum.get(INTACT, {}).get("systems", {}).get("v3.1", {})
    observed = {
        "C1": core.get("cleared", {}).get("share"),
        "C2": weighted["v3.1"]["legitimate_cleared"]["share"],
        "C3": weighted["v3.1"]["legitimate_labelled_malicious"]["share"],
        "C4": weighted["v3.1"]["second_look_outside_imc25"]["share"],
        "C5": imc_block["read_as_legitimate"]["share"],
        "C6": imc_block["read_as_legitimate_with_nothing_to_hold"]["share"],
        "C7": reviewer["model_agrees_with_source_label"]["share"],
        "C8": stability["same_v3.1_outcome"]["share"],
    }
    met = {
        "C1": lambda v: v <= 0.03, "C2": lambda v: v >= 0.90, "C3": lambda v: v <= 0.02, "C4": lambda v: v <= 0.10,
        "C5": lambda v: 0.35 <= v <= 0.51, "C6": lambda v: v >= 0.65,
        "C7": lambda v: v <= 0.50 and reviewer["model_agrees_with_source_label"]["share"] < reviewer["kept_malicious"]["share"]
        and reviewer["fisher_exact_p"] < 0.01,
        "C8": lambda v: v >= 0.90,
    }
    claims = [{"id": key, "name": name, "pass_mark": mark, "observed": observed[key],
               "met": bool(met[key](observed[key])) if observed[key] is not None else None} for key, name, mark in CLAIMS]

    unanswered = {"facts": int(sum(not p.facts.available for p in processed)),
                  "judgement": int(sum(not p.judgement.available for p in processed))}
    complete = max(unanswered.values()) <= MAX_UNANSWERED * len(processed)
    factual = supported = 0
    for t, p in zip(triage["v3.1"], processed):
        for statement in t.explanation:
            verdict = policy.grounded(statement, p, registry_mod.default())
            if verdict is not None:
                factual += 1
                supported += bool(verdict)
    return {"clear_below": bar, "messages": {"fresh": int(is_fresh.sum()), "reviewer_dropped": total},
            "complete": bool(complete),
            "claims": claims, "claims_met": sum(bool(c["met"]) for c in claims), "claims_total": len(claims),
            "by_stratum": by_stratum, "weighted": weighted, "v3.1_against_v3": paired, "imc25_smishing": imc_block,
            "reviewer_dropped": reviewer, "stability": stability, "without_a_usable_answer": unanswered,
            "basis_counts_v3.1": dict(sorted(collections.Counter(t.basis for t, f in zip(triage["v3.1"], is_fresh) if f).items())),
            "grounding_v3.1": {"factual_statements": factual, "grounded": supported}}


def _costs(processed, repeats) -> dict:
    usage = llm_run.usage_summary(processed)
    repeat = [r for r in repeats.values() if r is not None]
    usage[REPEAT_STAGE] = {"calls": len(repeat), "cost_usd": round(sum(r.cost_usd or 0.0 for r in repeat), 4),
                           "errors": sum(bool(r.error) for r in repeat)}
    return usage


def execute(llm: llm_base.CachedLLM, *, run_block: dict | None = None) -> dict:
    registry = registry_mod.default()
    records = load_records()
    processed, repeats = answers(records, llm, registry)
    tag = llm_run.run_tag(llm)
    results = {"schema": "detector.v31_confirmation/1", "run_tag": tag,
               **analyse(records, processed, repeats, classifier_opinions(records, processed, tag, registry), bar_mod.clear_below()),
               "cost": _costs(processed, repeats)}
    if run_block is not None:
        results["run"] = run_block
    return results, processed


def run_paid() -> dict:
    problems = freeze_v31.verify()
    if problems:
        raise SystemExit("the v3.1 freeze does not verify, so nothing is run:\n  " + "\n  ".join(problems))
    if RESULTS.exists() and json.loads(RESULTS.read_text(encoding="utf-8")).get("complete", True):
        raise SystemExit(f"{RESULTS.name} already exists: the confirmation run is made once. Use --analyse to recompute from the cache.")
    # An incomplete result (too many calls failed) may be resumed: failed calls are not cached, so only they are paid again.
    from .. import setkey

    setkey.use_stored_key()
    llm = llm_base.build()
    before = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    log(f"model: {llm.provider.name} / {llm.provider.model}; spend so far ${before['spent_usd']:.2f} of cap ${llm.meter.cap:.2f}")
    results, processed = execute(llm)
    after = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    results["run"] = {"started_utc": started, "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "paid_calls": after["paid_calls"] - before["paid_calls"],
                      "spend_usd": round(after["spent_usd"] - before["spent_usd"], 4),
                      "spend_total_usd": after["spent_usd"], "cap_usd": llm.meter.cap,
                      "freeze": json.loads(freeze_v31.PATH.read_text(encoding="utf-8")).get("frozen_at_utc")}
    llm_run.write_audit(processed, llm_run.run_tag(llm), "v31_fresh")
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return results


def analyse_again() -> dict:
    if not RESULTS.exists():
        raise SystemExit("there is no confirmation result yet; --analyse only recomputes one from the cache")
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
    artifact("v3", "v31_rehearsal.json").write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    return {"messages": results["messages"], "claims_evaluated": sum(c["met"] is not None for c in results["claims"]),
            "strata": sorted(results["by_stratum"]), "asked_twice": results["stability"]["asked_twice"],
            "without_a_usable_answer": results["without_a_usable_answer"]}


def _print(results: dict) -> None:
    for claim in results["claims"]:
        verdict = "n/a" if claim["met"] is None else ("met" if claim["met"] else "NOT met")
        value = "n/a" if claim["observed"] is None else f"{claim['observed']:.3f}"
        log(f"  {claim['id']} {verdict:8s} observed {value}  ({claim['pass_mark']})")
    log(f"pass marks met: {results['claims_met']} of {results['claims_total']}")
    if not results.get("complete", True):
        log(f"INCOMPLETE: messages without a usable answer {results['without_a_usable_answer']}; run --run again to retry only those")
    for name, block in results["by_stratum"].items():
        cells = "  ".join(f"{system}: {s['cleared']['rows']}/{s['second_look']['rows']}/{s['labelled_malicious']['rows']}"
                          for system, s in block["systems"].items())
        log(f"  {name:16s} n={block['rows']:4d}  cleared/second look/labelled malicious  {cells}")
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
        print(json.dumps(dry(load_records()), indent=1))
    elif args.rehearse:
        print(json.dumps(rehearse(), indent=1))
    else:
        results = run_paid() if args.run else analyse_again()
        _print(results)
        log(f"written {RESULTS}")


if __name__ == "__main__":
    main()
