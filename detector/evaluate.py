"""The frozen evaluation. Run once, after the freeze file has been approved.

    py -m detector.evaluate

    py -m detector.evaluate --rehearsal    dry run on training messages, stand-in model, no held-out data

It refuses to run unless ``FREEZE.json`` exists and every hash in it still
matches. It reads the held-out labels (logged), makes the model calls for the
held-out messages (paid; inside the spend cap), scores every system, and
writes ``reports/results.json`` with aggregates only: no message text.

Views
    binary   malicious (smishing or spam) against legitimate. Kept for
             comparison with the earlier paper; spam counts as malicious here
             and nowhere else.
    threat   smishing against everything else. This is the detector's own
             question; spam is not a threat.
"""

from __future__ import annotations

import argparse
import collections
import json

import numpy as np

from . import combiner as combiner_mod
from . import features as features_mod
from . import folds as folds_mod
from . import freeze as freeze_mod
from . import llm_run
from . import outputs as outputs_mod
from . import registry as registry_mod
from . import rules as rules_mod
from . import stats
from . import testsets
from .facts.llm_facts import LLMFacts
from .llm import base as llm_base
from .paths import PACKAGE_ROOT, artifact

RESULTS = PACKAGE_ROOT / "reports" / "results.json"
LABELS = folds_mod.LABELS
PRIOR_TO_LABEL = {"phishing": "smishing", "spam": "spam", "legitimate": "ham", "malicious": "malicious"}


def _argmax_labels(logp: np.ndarray) -> list[str]:
    return [LABELS[i] for i in logp.argmax(axis=1)]


def _judgement_labels(judgements) -> list[str | None]:
    return [outputs_mod.JUDGEMENT_TO_LABEL[j.label] if j is not None and j.available else None for j in judgements]


def predict_all(processed, scores: dict, bundles: dict, thresholds: dict, registry) -> tuple[dict, dict]:
    """Every system's label per message, plus the full decisions of the detector itself.

    ``scores`` maps a base-model variant ("all", "core") to ``(tfidf_logp, transformer_logp)``.
    ``thresholds`` maps a combiner variant to its list of threshold sets, primary first.
    """

    X = {variant: features_mod.matrix(processed, *pair, registry) for variant, pair in scores.items()}
    proba = {name: combiner_mod.predict(bundle, X[bundle["base_variant"]]) for name, bundle in bundles.items()}
    systems: dict[str, list] = {}

    def run(name, variant, threshold_index=0, use_rules=True, rule_results=None):
        decisions = []
        for i, p in enumerate(processed):
            subject = p if rule_results is None else llm_run.Processed(p.item, p.det, p.facts, p.judgement, p.plain, rule_results[i], p.calls)
            decisions.append(outputs_mod.decide(subject, proba[variant][i], thresholds[variant][threshold_index], use_rules=use_rules))
        systems[name] = [d.label for d in decisions]
        return decisions

    detector = run("detector", "full")
    for index, block in enumerate(thresholds["full"][1:], 1):
        run(f"detector@spec{block['specificity_target']}", "full", index)
    run("ablation_no_rules", "full", use_rules=False)
    for variant in ("no_llm", "no_transformer", "no_judgement", "no_extended_sources"):
        if variant in bundles:
            run(f"ablation_{variant}" if variant != "no_llm" else "ablation_no_llm_features", variant)
    if "no_llm" in bundles:  # no model anywhere: the rules see no model facts either
        blind = [rules_mod.evaluate(p.det, LLMFacts(available=False), registry) for p in processed]
        run("llm_free", "no_llm", rule_results=blind)
    systems["tfidf_baseline"] = _argmax_labels(scores["all"][0])
    systems["transformer_alone"] = _argmax_labels(scores["all"][1])
    systems["llm_judgement_alone"] = _judgement_labels([p.judgement for p in processed])
    systems["plain_llm"] = _judgement_labels([p.plain for p in processed])
    return systems, {"detector": detector}


def _binary(labels: list) -> np.ndarray:
    """True = malicious. A system that gave no answer is counted as not flagging the message."""

    return np.array([label is not None and outputs_mod.collapse(label) == "malicious" for label in labels])


def _threat(labels: list) -> np.ndarray:
    return np.array([label is not None and outputs_mod.threat(label) == "threat" for label in labels])


def _block(gold: list[str], predicted: list, mask: np.ndarray, three_way: bool) -> dict:
    y = _binary(gold)[mask]
    pred = _binary(predicted)[mask]
    out = {"n": int(mask.sum()), "no_answer": int(sum(p is None for p, keep in zip(predicted, mask) if keep)),
           "binary": {**stats.metrics(y, pred), "ci95": stats.bootstrap_ci(y, pred) if 0 < y.sum() < len(y) else None}}
    if three_way:
        yt, pt = _threat(gold)[mask], _threat(predicted)[mask]
        out["threat"] = {**stats.metrics(yt, pt), "ci95": stats.bootstrap_ci(yt, pt) if 0 < yt.sum() < len(yt) else None}
        kept_gold = [g for g, keep in zip(gold, mask) if keep]
        kept_pred = [p if p is not None else "ham" for p, keep in zip(predicted, mask) if keep]
        out["per_class"] = stats.per_class(kept_gold, kept_pred, LABELS)
    return out


def _paired(gold: list[str], a: list, b: list, mask: np.ndarray) -> dict:
    y = _binary(gold)[mask]
    pa, pb = _binary(a)[mask], _binary(b)[mask]
    return {"n": int(mask.sum()), "mcnemar_exact": stats.mcnemar_exact(pa == y, pb == y),
            "difference_a_minus_b": stats.paired_bootstrap_difference(y, pa, pb) if 0 < y.sum() < len(y) else None}


def analyse(cases, systems: dict, decisions: dict, processed, registry, *, ncsu_ids: set[str] | None = None) -> dict:
    """All metrics for one held-out set. ``cases`` carry the gold labels."""

    gold = [case.label for case in cases]
    everything = np.ones(len(cases), dtype=bool)
    masks = {"all": everything}
    if any(case.in_267 for case in cases):
        masks["matched_267"] = np.array([case.in_267 for case in cases])
    for stratum in sorted({case.stratum for case in cases}):
        if stratum != "transfer":
            masks[f"stratum_{stratum}"] = np.array([case.stratum == stratum for case in cases])
    for source in sorted({case.source for case in cases if case.stratum == "transfer"}):
        masks[f"source_{source}"] = np.array([case.source == source for case in cases])

    all_systems = dict(systems)
    binary_only = set()
    if any(case.adopted_p0 for case in cases):
        all_systems["adopted_p0"] = [PRIOR_TO_LABEL.get(case.adopted_p0) if case.adopted_p0 else None for case in cases]
        all_systems["adopted_p1"] = [PRIOR_TO_LABEL.get(case.adopted_p1) if case.adopted_p1 else None for case in cases]
        all_systems["frozen_p0"] = [case.frozen_p0 if case.frozen_p0 else None for case in cases]
        binary_only.add("frozen_p0")

    out: dict = {"n": len(cases), "gold_counts": dict(collections.Counter(gold)), "systems": {}, "paired": {}}
    for name, predicted in all_systems.items():
        out["systems"][name] = {view: _block(gold, predicted, mask, name not in binary_only)
                                for view, mask in masks.items() if mask.any()}
    for rival in ("adopted_p0", "frozen_p0", "plain_llm", "tfidf_baseline", "llm_judgement_alone", "ablation_no_rules",
                  "ablation_no_llm_features", "ablation_no_transformer", "ablation_no_extended_sources", "llm_free"):
        if rival not in all_systems:
            continue
        answered = np.array([label is not None for label in all_systems[rival]])
        out["paired"][f"detector_vs_{rival}"] = {
            view: _paired(gold, all_systems["detector"], all_systems[rival], mask & answered)
            for view, mask in masks.items() if (mask & answered).any() and view in ("all", "matched_267", "stratum_conforming", "stratum_unreachable")
        }

    # Staff verdict: how often it commits, and what it commits on.
    verdicts = [d.staff_verdict for d in decisions["detector"]]
    by_verdict = {}
    for verdict in (rules_mod.VERDICT_CONTRADICTS, rules_mod.VERDICT_MATCHES, rules_mod.VERDICT_UNVERIFIED):
        rows = [g for g, v in zip(gold, verdicts) if v == verdict]
        by_verdict[verdict] = {"n": len(rows), "gold": dict(collections.Counter(rows))}
    fired = collections.Counter(rule for d in decisions["detector"] for rule in d.rules_fired)
    fired_gold = {rule: dict(collections.Counter(g for g, d in zip(gold, decisions["detector"]) if rule in d.rules_fired))
                  for rule in rules_mod.RULES}
    out["staff_verdict"] = {
        "by_verdict": by_verdict,
        "abstention_rate": by_verdict[rules_mod.VERDICT_UNVERIFIED]["n"] / len(cases),
        "abstention_ci95": stats.wilson(by_verdict[rules_mod.VERDICT_UNVERIFIED]["n"], len(cases)),
        "rules_fired": dict(fired), "rules_fired_by_gold": fired_gold,
    }

    # Grounding: can every factual statement in the explanations be re-checked?
    factual = supported = statements = 0
    for decision, p in zip(decisions["detector"], processed):
        for statement in decision.explanation:
            statements += 1
            verdict = outputs_mod.grounded(statement, p, registry)
            if verdict is not None:
                factual += 1
                supported += bool(verdict)
    fully = sum(all(outputs_mod.grounded(s, p, registry) is not False for s in d.explanation)
                for d, p in zip(decisions["detector"], processed))
    offered = sum(p.facts.quotes_offered for p in processed)
    dropped = sum(p.facts.quotes_dropped for p in processed)
    out["grounding"] = {
        "statements": statements, "factual_statements": factual, "grounded_factual_statements": supported,
        "grounding_rate": supported / factual if factual else None,
        "explanations_fully_grounded": fully, "explanations": len(cases),
        "model_quotes_offered": offered, "model_quotes_dropped_as_non_literal": dropped,
        "model_quote_literal_rate": 1 - dropped / offered if offered else None,
        "messages_without_model_facts": sum(not p.facts.available for p in processed),
        "messages_without_judgement": sum(not p.judgement.available for p in processed),
    }
    out["cost_and_latency"] = llm_run.usage_summary(processed)

    if ncsu_ids:
        # Sensitivity: legitimate held-out messages that also appear in the NCSU release.
        affected = np.array([case.case_id in ncsu_ids and case.label == "ham" for case in cases])
        block = {"n_affected": int(affected.sum()), "excluded": {}, "relabelled_malicious": {}}
        relabelled = ["smishing" if flag else g for g, flag in zip(gold, affected)]
        for name in ("detector", "adopted_p0", "frozen_p0", "plain_llm", "tfidf_baseline"):
            if name in all_systems:
                block["excluded"][name] = _block(gold, all_systems[name], ~affected, False)["binary"]
                block["relabelled_malicious"][name] = _block(relabelled, all_systems[name], everything, False)["binary"]
        out["ncsu_sensitivity"] = block
    return out


def _final_scores(texts: list[str]) -> dict:
    from .models import tfidf, transformer

    out = {}
    for variant in ("all", "core"):
        out[variant] = (tfidf.load_final(variant)(texts), transformer.load_final(variant)(texts))
    return out


def score_set(name: str, cases, with_evidence: bool, llm, tag: str, bundles: dict, thresholds: dict, registry,
              ncsu_ids: set[str] | None) -> dict:
    """Model calls, every system's predictions and all metrics for one set of labelled cases."""

    print(f"== {name}: {len(cases)} messages")
    texts = {case.case_id: case.text for case in cases}
    if len(texts) != len(cases):
        raise SystemExit(f"{name}: case ids are not unique, predictions could not be lined up with labels")
    items = llm_run.held_out_items(texts, with_evidence=with_evidence)
    processed = llm_run.process(items, llm, plain=True)
    if [p.item.uid for p in processed] != [case.case_id for case in cases]:
        raise SystemExit(f"{name}: processed messages are not in the order of the cases")
    llm_run.write_audit(processed, tag, name)
    systems, decisions = predict_all(processed, _final_scores([case.text for case in cases]), bundles, thresholds, registry)
    block = analyse(cases, systems, decisions, processed, registry, ncsu_ids=ncsu_ids)
    with open(artifact("evaluation", f"{name}_predictions.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for i, case in enumerate(cases):
            handle.write(json.dumps({"case_id": case.case_id, "gold": case.label,
                                     "systems": {system: labels[i] for system, labels in systems.items()},
                                     "decision": decisions["detector"][i].as_dict()}, ensure_ascii=False) + "\n")
    return block


def rehearse(per_label: int = 60) -> None:
    """The whole evaluation path on *training* messages with the offline stand-in model.

    No held-out message is read, no paid call is made and nothing is written
    outside ``artifacts/``. It needs ``pipeline combine --fake`` to have run.
    The numbers mean nothing as results (the base models have seen these
    messages); the point is that every step runs and that predictions line up
    with labels: the classifiers must be nearly perfect on their own training
    rows, and a misalignment would show as chance-level accuracy.
    """

    from .corpus import load_pool

    registry = registry_mod.default()
    llm = llm_base.build(fake=True)
    tag = llm_run.run_tag(llm)
    summary = combiner_mod.load_summary(tag)
    bundles = {name: combiner_mod.load(tag, name) for name in summary}
    thresholds = {name: block["thresholds"] for name, block in summary.items()}
    rng = np.random.default_rng(folds_mod.SEED)
    pool = load_pool()
    cases = []
    for label in LABELS:
        rows = [row for row in pool if row["label"] == label]
        for index in rng.choice(len(rows), size=min(per_label, len(rows)), replace=False):
            row = rows[int(index)]
            cases.append(testsets.TestCase(case_id=row["uid"], text=row["text"], label=label, stratum="transfer", source="training"))
    block = score_set("rehearsal", cases, False, llm, tag, bundles, thresholds, registry, None)
    artifact("evaluation", "rehearsal_results.json").write_text(json.dumps(block, indent=1, sort_keys=True), encoding="utf-8")
    for system in ("tfidf_baseline", "transformer_alone", "detector"):
        table = block["systems"][system]["all"]["per_class"]["confusion"]
        accuracy = sum(table[label][label] for label in LABELS) / len(cases)
        print(f"rehearsal: {system} three-way accuracy on its own training rows {accuracy:.3f}")
        if system != "detector" and accuracy < 0.75:  # chance is 0.33; a balanced sample is harder than the pool
            raise SystemExit(f"rehearsal failed: {system} scores {accuracy:.3f} on rows it was trained on; predictions are misaligned")
    print("rehearsal passed: every step ran and predictions line up with labels")


def run(args) -> None:
    if args.rehearsal:
        return rehearse()
    problems = freeze_mod.verify()
    if problems and not args.allow_drift:
        raise SystemExit("refusing to evaluate, the freeze does not hold:\n  " + "\n  ".join(problems))
    if RESULTS.exists() and not args.again:
        raise SystemExit(f"{RESULTS} already exists. The evaluation is meant to run once; pass --again to repeat it "
                         "(answers are cached, so a repeat reproduces the same numbers and is logged).")
    registry = registry_mod.default()
    llm = llm_base.build()
    tag = llm_run.run_tag(llm)
    summary = combiner_mod.load_summary(tag)
    bundles = {name: combiner_mod.load(tag, name) for name in summary}
    thresholds = {name: block["thresholds"] for name, block in summary.items()}
    reason = "frozen evaluation" + (" (repeat)" if RESULTS.exists() else "")
    sets = {
        "test_283": (testsets.load_test_labelled(reason), True),
        "transfer_209": (testsets.load_transfer_labelled(reason), False),
    }
    ncsu = set(json.loads(artifact("corpus", "held_out_in_ncsu.json").read_text(encoding="utf-8")))
    results = {"schema": "detector.results/1", "run_tag": tag, "freeze_problems": problems,
               "model": {"provider": llm.provider.name, "model": llm.provider.model}, "sets": {}}
    for name, (cases, with_evidence) in sets.items():
        results["sets"][name] = score_set(name, cases, with_evidence, llm, tag, bundles, thresholds, registry,
                                          ncsu if name == "test_283" else None)
    results["spend_usd_total"] = llm.meter.spent()
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for name, block in results["sets"].items():
        detector = block["systems"]["detector"]["all"]["binary"]
        print(f"{name}: detector binary view recall {detector['recall']:.3f}, specificity {detector['specificity']:.3f}, "
              f"balanced accuracy {detector['balanced_accuracy']:.3f}")
    print(f"written {RESULTS}; total spend ${results['spend_usd_total']:.2f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--again", action="store_true", help="repeat an evaluation that already has results (logged)")
    parser.add_argument("--allow-drift", action="store_true", help="run although the freeze no longer matches (recorded in the results)")
    parser.add_argument("--rehearsal", action="store_true",
                        help="dry run on training messages with the offline stand-in model: no held-out data, no paid call")
    from . import setkey

    setkey.use_stored_key()
    run(parser.parse_args())
