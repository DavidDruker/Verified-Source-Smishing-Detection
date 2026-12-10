"""Re-score the v3 decision layer on model answers that are already cached. No model call, no cost.

    py -m detector.v3.devscore

This is a development check, not an evaluation:

- On the training subset the second opinion is out of fold, so those numbers
  are the cleanest ones here.
- On the 283 and the transfer 209 the numbers are a replay of the one v2
  evaluation's cached answers. v3 was designed after looking at those sets, so
  what it scores there is optimistic and is not a held-out result.

The model client is built in offline-replay mode: a request that is not in the
cache is an error, so the run cannot spend anything. Reading the held-out
labels again is logged like every other read.

Writes ``reports/v3_dev.json`` (aggregates only, no message text) and a
per-message file under the gitignored ``artifacts/v3/``.
"""

from __future__ import annotations

import collections
import json

import numpy as np

from .. import combiner as combiner_mod
from .. import folds as folds_mod
from .. import llm_run
from .. import outputs as outputs_mod
from .. import registry as registry_mod
from .. import stats
from .. import testsets
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT, artifact
from . import bar as bar_mod
from . import check, policy

OUT = PACKAGE_ROOT / "reports" / "v3_dev.json"
LABELS = folds_mod.LABELS
REASON = "development re-score of the v3 decision layer after the evaluation (not a held-out result)"
V2_OUTCOME = {"ham": policy.LEGITIMATE, "spam": policy.SPAM, "smishing": policy.SMISHING, None: policy.SECOND_LOOK}


def _share(mask: np.ndarray, within: np.ndarray, w: np.ndarray) -> float | None:
    total = w[within].sum()
    return float(w[mask & within].sum() / total) if total > 0 else None


def _rate(mask: np.ndarray, within: np.ndarray, w: np.ndarray) -> dict:
    return {"share": _share(mask, within, w), "rows": int((mask & within).sum()), "of": int(within.sum())}


def summarise(gold: list[str], outcomes: list[str], weights=None, *, intervals: bool = False) -> dict:
    """Where each gold class ends up, and the few rates that say whether the triage is safe and useful.

    ``weights`` are the training subset's sampling weights; shares are weighted, row counts never are.
    """

    g, o = np.array(gold), np.array(outcomes)
    w = np.ones(len(g)) if weights is None else np.asarray(weights, dtype=np.float64)
    everything = np.ones(len(g), dtype=bool)
    ham, malicious, smishing = g == "ham", g != "ham", g == "smishing"
    cleared, second = o == policy.LEGITIMATE, o == policy.SECOND_LOOK
    flagged = (o == policy.SPAM) | (o == policy.SMISHING)
    out = {
        "n": int(len(g)), "weighted": weights is not None,
        "by_gold": {label: {"rows": int((g == label).sum()),
                            **{outcome: _share(o == outcome, g == label, w) for outcome in policy.OUTCOMES}} for label in LABELS},
        "counts": {label: {outcome: int(((g == label) & (o == outcome)).sum()) for outcome in policy.OUTCOMES} for label in LABELS},
        "malicious_cleared": _rate(cleared, malicious, w),
        "smishing_cleared": _rate(cleared, smishing, w),
        "legitimate_cleared": _rate(cleared, ham, w),
        "legitimate_second_look": _rate(second, ham, w),
        "legitimate_labelled_malicious": _rate(flagged, ham, w),
        "second_look": _rate(second, everything, w),
        "smishing_called_smishing": _rate(o == policy.SMISHING, smishing, w),
        "spam_called_spam": _rate(o == policy.SPAM, g == "spam", w),
        "smishing_outcome_is_smishing": _rate(smishing, o == policy.SMISHING, w),
    }
    if intervals and 0 < malicious.sum() < len(g):
        out["binary"] = {
            # A message in "second look" is not cleared, so in the paper's binary view it counts as flagged...
            "second_look_counts_as_flagged": {**stats.metrics(malicious, ~cleared), "ci95": stats.bootstrap_ci(malicious, ~cleared)},
            # ...and counting it as cleared shows what the judgement alone would have let through.
            "second_look_counts_as_cleared": {**stats.metrics(malicious, flagged), "ci95": stats.bootstrap_ci(malicious, flagged)},
        }
    return out


def _grounding(triages: list[policy.Triage], processed, registry) -> dict:
    factual = supported = statements = 0
    for triage, p in zip(triages, processed):
        for statement in triage.explanation:
            statements += 1
            verdict = policy.grounded(statement, p, registry)
            if verdict is not None:
                factual += 1
                supported += bool(verdict)
    return {"statements": statements, "factual_statements": factual, "grounded_factual_statements": supported,
            "grounding_rate": supported / factual if factual else None}


def _latency(processed) -> dict:
    pairs = [((p.calls.get("facts") or {}).get("latency_s"), (p.calls.get("judgement") or {}).get("latency_s")) for p in processed]
    pairs = [(a, b) for a, b in pairs if a and b]
    if not pairs:
        return {}
    one_after_the_other, side_by_side = [a + b for a, b in pairs], [max(a, b) for a, b in pairs]
    q = lambda values, p: float(np.percentile(values, p))
    return {"messages": len(pairs),
            "one_after_the_other_s": {"median": q(one_after_the_other, 50), "p95": q(one_after_the_other, 95)},
            "side_by_side_s": {"median": q(side_by_side, 50), "p95": q(side_by_side, 95)}}


def score(gold: list[str], processed, opinions: list[str], v2_labels: list, registry, weights=None, *,
          intervals: bool = False, slices: dict[str, np.ndarray] | None = None,
          clear_below: int | None = None) -> tuple[dict, list[policy.Triage]]:
    """v3, v3 without the second opinion, v2 and (when ``clear_below`` is given) v3.1, on the same messages."""

    triages = check.triage_many(processed, opinions)
    outright = check.triage_many(processed, [None] * len(processed))
    systems = {
        "v3": [t.outcome for t in triages],
        "judgement_decides_outright": [t.outcome for t in outright],
        "v2_detector": [V2_OUTCOME[label] for label in v2_labels],
    }
    if clear_below is not None:
        systems["v3.1"] = [t.outcome for t in check.triage_many(processed, clear_below=clear_below)]
    block = {
        "n": len(gold), "gold_counts": dict(collections.Counter(gold)),
        "systems": {name: summarise(gold, outcomes, weights, intervals=intervals) for name, outcomes in systems.items()},
        "basis_by_gold": {basis: dict(collections.Counter(g for g, t in zip(gold, triages) if t.basis == basis))
                          for basis in policy.BASES},
        "second_opinion_by_gold": {label: dict(collections.Counter(o for g, o in zip(gold, opinions) if g == label)) for label in LABELS},
        "grounding": _grounding(triages, processed, registry),
        "latency": _latency(processed),
    }
    if slices:
        block["slices"] = {name: {system: summarise([g for g, keep in zip(gold, mask) if keep],
                                                    [o for o, keep in zip(outcomes, mask) if keep],
                                                    None if weights is None else np.asarray(weights)[mask])
                                  for system, outcomes in systems.items()}
                           for name, mask in slices.items() if mask.any()}
    return block, triages


def _write_triages(name: str, gold: list[str], triages: list[policy.Triage]) -> None:
    with open(artifact("v3", f"{name}_triage.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for label, triage in zip(gold, triages):
            handle.write(json.dumps({"gold": label, **triage.as_dict()}, ensure_ascii=False) + "\n")


def _require_answers(name: str, processed) -> None:
    missing = sum(not (p.facts.available and p.judgement.available) for p in processed)
    if missing:
        raise SystemExit(f"{name}: {missing} messages have no cached model answer. This script never calls the model; "
                         "it only replays answers the earlier runs already paid for.")


def train_block(llm, tag: str, registry, summary: dict) -> dict:
    from ..pipeline import _subset_rows

    rows, chosen = _subset_rows()
    gold = [row["label"] for row in rows]
    weights = np.array([entry["weight"] for entry in chosen], dtype=np.float64)
    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False, registry=registry, log=lambda *_: None)
    _require_answers("training subset", processed)
    variant = check.SECOND_OPINION_VARIANT
    second_oof = np.load(artifact("combiner", tag, f"{variant}_oof.npy"))
    full_oof = np.load(artifact("combiner", tag, "full_oof.npy"))
    if len(second_oof) != len(rows) or len(full_oof) != len(rows):
        raise SystemExit("the saved out-of-fold predictions do not line up with the training subset")
    opinions = check.labels_from_proba(second_oof, summary[variant]["thresholds"][0])
    v2 = [outputs_mod.decide(p, full_oof[i], summary["full"]["thresholds"][0]).label for i, p in enumerate(processed)]
    has_link = np.array([bool(p.det.urls) for p in processed])
    source = np.array([entry["stratum"].split("/", 1)[-1] for entry in chosen])
    slices = {"with_readable_link": has_link, "without_readable_link": ~has_link,
              **{f"source_{name}": source == name for name in sorted(set(source))}}
    block, triages = score(gold, processed, opinions, v2, registry, weights, slices=slices, clear_below=_bar())
    block["note"] = "out of fold: neither the second opinion nor v2's combiner saw these rows' labels when scoring them"
    _write_triages("train_subset", gold, triages)
    return block


def held_out_block(name: str, cases, with_evidence: bool, llm, second: check.SecondOpinion, registry) -> dict:
    texts = {case.case_id: case.text for case in cases}
    gold = [case.label for case in cases]
    processed = llm_run.process(llm_run.held_out_items(texts, with_evidence=with_evidence), llm, plain=False,
                                registry=registry, log=lambda *_: None)
    if [p.item.uid for p in processed] != [case.case_id for case in cases]:
        raise SystemExit(f"{name}: replayed messages are not in the order of the cases")
    _require_answers(name, processed)
    opinions = second.labels(processed)

    # The replay must reproduce what the evaluation saved, message by message.
    saved = {}
    with open(artifact("evaluation", f"{name}_predictions.jsonl"), encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            saved[record["case_id"]] = record
    no_rule = [not saved[p.item.uid]["decision"]["rules_fired"] for p in processed]
    replay = {
        "judgement_labels_differ": sum(policy.judgement_label(p) != saved[p.item.uid]["systems"]["llm_judgement_alone"] for p in processed),
        "second_opinion_differs_from_saved_ablation": sum(
            opinion != saved[p.item.uid]["systems"]["ablation_no_transformer"]
            for p, opinion, plain in zip(processed, opinions, no_rule) if plain),
        "gold_labels_differ": sum(saved[case.case_id]["gold"] != case.label for case in cases),
    }
    if any(replay.values()):
        raise SystemExit(f"{name}: the replay does not reproduce the saved evaluation: {replay}")

    v2 = [saved[case.case_id]["systems"]["detector"] for case in cases]
    slices = None
    if any(case.stratum != "transfer" for case in cases):
        slices = {f"links_{stratum}": np.array([case.stratum == stratum for case in cases])
                  for stratum in sorted({case.stratum for case in cases})}
    block, triages = score(gold, processed, opinions, v2, registry, intervals=True, slices=slices, clear_below=_bar())
    block["replay_check"] = {**replay, "messages": len(cases)}
    block["note"] = "replay of answers cached by the one v2 evaluation; v3 was designed after seeing this set"
    _write_triages(name, gold, triages)
    return block


def _bar() -> int | None:
    """v3.1's bar for clearing, when it has been derived. It comes from the training subset only (see ``bar``)."""

    return bar_mod.clear_below() if bar_mod.PATH.exists() else None


def run() -> dict:
    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    tag = llm_run.run_tag(llm)
    summary = combiner_mod.load_summary(tag)
    spent_before = llm.meter.spent()
    results = {
        "schema": "detector.v3_dev/1",
        "status": "development check after the evaluation; not covered by FREEZE.json; not a held-out result",
        "run_tag": tag, "second_opinion_variant": check.SECOND_OPINION_VARIANT,
        "second_opinion_thresholds": summary[check.SECOND_OPINION_VARIANT]["thresholds"][0],
        "v31_clear_below": _bar(),
        "sets": {"train_subset": train_block(llm, tag, registry, summary)},
    }
    second = check.SecondOpinion(tag, registry)
    for name, loader, with_evidence in (("test_283", testsets.load_test_labelled, True),
                                        ("transfer_209", testsets.load_transfer_labelled, False)):
        results["sets"][name] = held_out_block(name, loader(REASON), with_evidence, llm, second, registry)
    spent_after = llm.meter.spent()
    if spent_after != spent_before:
        raise SystemExit(f"spend changed during an offline replay: ${spent_before:.2f} -> ${spent_after:.2f}")
    results["model_calls_made"] = 0
    results["spend_usd_total_unchanged"] = spent_after
    OUT.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return results


def _print(results: dict) -> None:
    for name, block in results["sets"].items():
        print(f"== {name}: {block['n']} messages, gold {block['gold_counts']}")
        for system, s in block["systems"].items():
            unit = "weighted share" if s["weighted"] else "rows"
            cells = []
            for label in LABELS:
                values = s["by_gold"][label] if s["weighted"] else s["counts"][label]
                cells.append(f"{label}: " + "/".join(f"{values[o]:.3f}" if s["weighted"] else str(values[o]) for o in policy.OUTCOMES))
            print(f"  {system:28s} {' | '.join(cells)}   ({unit}: cleared/second look/spam/smishing)")
            print(f"  {'':28s} malicious cleared {s['malicious_cleared']['rows']} of {s['malicious_cleared']['of']}; "
                  f"legitimate cleared {s['legitimate_cleared']['rows']} of {s['legitimate_cleared']['of']}; "
                  f"second look {s['second_look']['rows']} of {s['n']}")
    print(f"written {OUT}; model calls made: 0; spend unchanged at ${results['spend_usd_total_unchanged']:.2f}")


if __name__ == "__main__":
    _print(run())
