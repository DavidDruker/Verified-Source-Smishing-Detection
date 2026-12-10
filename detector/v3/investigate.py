"""Why does the model read so many IMC25 smishing messages as legitimate? Cached answers only: no model call.

    py -m detector.v3.investigate

v3's re-score showed the model reading 43% of the training subset's IMC25
smishing as legitimate, against 5% for the other sources. This script counts
what those messages contain, checks what the text classifier does with them,
and compares three signals that could send a "legitimate" reading to second
look: the classifier (v3), the model's own stated doubt, and a structural rule.

It also uses a review the earlier project made before any prediction existed:
of 300 candidates for the transfer set, a reviewer dropped 91 because the
source's label did not fit the visible message. Some of those are in the
training subset, so their cached answers show whether the model disagrees with
the source's label on the same messages the reviewer doubted.

Development, not evaluation. The two held-out sets are replayed from the cache
and their labels are read again (logged). Writes ``reports/v3_investigation.json``
(counts and rates only, no message text).
"""

from __future__ import annotations

import collections
import json

import numpy as np
from sklearn.metrics import roc_auc_score

from .. import combiner as combiner_mod
from .. import llm_run
from .. import registry as registry_mod
from .. import rules as rules_mod
from .. import stats
from .. import testsets
from ..llm import base as llm_base
from ..models import tfidf
from ..paths import PACKAGE_ROOT, artifact, source_path
from . import check, policy, signals

OUT = PACKAGE_ROOT / "reports" / "v3_investigation.json"
REASON = "investigation after the evaluation: why the model reads IMC25 smishing as legitimate (development, not a held-out result)"
TRANSFER_DIR = "SS:research_extension/data/transfer/"
DOUBT_GRID = (3, 5, 8, 10, 15, 20, 30)  # whole percent
LABELS = ("ham", "spam", "smishing")


def _jsonl(spec: str) -> list[dict]:
    return [json.loads(line) for line in source_path(spec).read_text(encoding="utf-8").split("\n") if line.strip()]


def text_key(text: str) -> str:
    return " ".join(text.split()).casefold()


def reviewer_dropped() -> dict[str, dict]:
    """``{text key: {case_id, label, text}}`` for the candidates the earlier project's reviewer dropped before any prediction."""

    curation = json.loads(source_path(TRANSFER_DIR + "curation.json").read_text(encoding="utf-8"))
    dropped = {entry["case_id"] for entry in curation["excluded"]}
    label = {record["case_id"]: record["label"] for record in _jsonl(TRANSFER_DIR + "candidate_labels.jsonl")}
    return {text_key(record["text"]): {"case_id": record["case_id"], "label": label[record["case_id"]], "text": record["text"]}
            for record in _jsonl(TRANSFER_DIR + "candidate_pool.jsonl") if record["case_id"] in dropped}


def _counts(values) -> dict:
    return dict(sorted(collections.Counter(values).items()))


def reading_by_stratum(strata, readings, weights) -> dict:
    out = {}
    for name in sorted(set(strata)):
        mask = np.array([s == name for s in strata])
        w = weights[mask]
        rows = [readings[i] for i in np.where(mask)[0]]
        out[name] = {"rows": int(mask.sum()), "pool_rows": float(round(w.sum())),
                     "read_as": {label: {"rows": rows.count(label),
                                         "share": float(w[np.array([r == label for r in rows])].sum() / w.sum())} for label in LABELS}}
    return out


def kinds_by_reading(processed, readings) -> dict:
    """Rows by what the text offers (``signals.EVIDENCE_KINDS``) and how the model read the message."""

    table = {kind: {label: 0 for label in LABELS} for kind in signals.EVIDENCE_KINDS}
    for p, reading in zip(processed, readings):
        table[signals.evidence_kind(p)][reading] += 1
    return table


def trigger_table(gold, processed, classifier_flags, weights=None) -> dict:
    """For each candidate trigger: what is cleared, what goes to second look, among messages the model read as legitimate."""

    g = np.array(gold)
    w = np.ones(len(g)) if weights is None else np.asarray(weights, dtype=np.float64)
    ham, malicious = g == "ham", g != "ham"
    readings = np.array([policy.judgement_label(p) for p in processed])
    contradicted = np.array([rules_mod.staff_verdict(p.rules)[0] == rules_mod.VERDICT_CONTRADICTS for p in processed])
    read_legit = (readings == "ham") & ~contradicted
    doubt = np.array([signals.doubt_percent(p) for p in processed])
    triggers = {"text classifier (v3)": np.asarray(classifier_flags, dtype=bool),
                **{f"model's doubt >= {t}%": doubt >= t for t in DOUBT_GRID},
                "organisation named and a link or number given": np.array([signals.names_organisation_and_points_somewhere(p) for p in processed]),
                "nothing (the judgement decides outright)": np.zeros(len(g), dtype=bool)}
    rows = {}
    for name, fires in triggers.items():
        cleared, second = read_legit & ~fires, read_legit & fires
        rows[name] = {
            "legitimate_cleared": {"rows": int((cleared & ham).sum()), "of": int(ham.sum()), "share": float(w[cleared & ham].sum() / w[ham].sum())},
            "malicious_cleared": {"rows": int((cleared & malicious).sum()), "of": int(malicious.sum()),
                                  "share": float(w[cleared & malicious].sum() / w[malicious].sum())},
            "second_look": {"rows": int(second.sum()), "of": int(len(g)), "share": float(w[second].sum() / w.sum())},
        }
    out = {"read_as_legitimate": {"legitimate": int((read_legit & ham).sum()), "malicious": int((read_legit & malicious).sum())},
           "triggers": rows}
    if (read_legit & ham).any() and (read_legit & malicious).any():
        # Does the signal rank the malicious messages above the legitimate ones, among those the model read as legitimate?
        out["auc_of_doubt_among_read_as_legitimate"] = float(roc_auc_score(malicious[read_legit], doubt[read_legit], sample_weight=w[read_legit]))
    return out


def train_block(llm, tag, registry, summary) -> tuple[dict, list, list, list]:
    from ..pipeline import _subset_rows

    rows, chosen = _subset_rows()
    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False, registry=registry, log=lambda *_: None)
    if not all(p.facts.available and p.judgement.available for p in processed):
        raise SystemExit("the training subset has messages with no cached model answer; this script never calls the model")
    gold = [row["label"] for row in rows]
    strata = [entry["stratum"] for entry in chosen]
    weights = np.array([entry["weight"] for entry in chosen], dtype=np.float64)
    readings = [policy.judgement_label(p) for p in processed]
    oof = np.load(artifact("combiner", tag, f"{check.SECOND_OPINION_VARIANT}_oof.npy"))
    flags = np.array([o != "ham" for o in check.labels_from_proba(oof, summary[check.SECOND_OPINION_VARIANT]["thresholds"][0])])

    pick = lambda name: [i for i, s in enumerate(strata) if s == name]
    imc, core = pick("smishing/imc25"), pick("smishing/core")
    sub = lambda idx: ([processed[i] for i in idx], [readings[i] for i in idx])
    misread = [i for i in imc if readings[i] == "ham"]
    nothing = sum(signals.evidence_kind(processed[i]) in signals.NOTHING_TO_HOLD for i in misread)
    by_type = collections.defaultdict(list)
    for i in imc:
        by_type[(rows[i].get("meta") or {}).get("scam_type") or "(none)"].append(readings[i] == "ham")
    doubt = np.array([signals.doubt_percent(processed[i]) for i in misread])
    not_imc = np.array([not s.endswith("imc25") for s in strata])
    keep = lambda mask: ([g for g, k in zip(gold, mask) if k], [p for p, k in zip(processed, mask) if k], flags[mask], weights[mask])

    # What the text classifier does with the misread rows: with and without IMC25 in its own training data.
    classifier = {}
    for variant, label in (("all", "trained on every source (these rows included)"), ("core", "trained without IMC25 and Munoz-Islam")):
        pred = tfidf.load_final(variant)([rows[i]["text"] for i in misread]).argmax(axis=1)
        classifier[label] = _counts(LABELS[j] for j in pred)

    block = {
        "rows": len(rows),
        "model_reading_by_stratum": reading_by_stratum(strata, readings, weights),
        "imc25_smishing": {"rows": len(imc), "read_as_legitimate": len(misread),
                           "by_what_the_text_offers": kinds_by_reading(*sub(imc)),
                           "read_as_legitimate_with_nothing_to_hold": {"rows": nothing, "of": len(misread)},
                           "read_as_legitimate_by_scam_type": {name: {"rows": int(sum(v)), "of": len(v)} for name, v in sorted(by_type.items())},
                           "doubt_percent_of_those_read_as_legitimate": {"median": float(np.median(doubt)),
                                                                         "share_at_least": {str(t): float((doubt >= t).mean()) for t in DOUBT_GRID}},
                           "text_classifier_on_those_read_as_legitimate": classifier},
        "other_source_smishing": {"rows": len(core), "read_as_legitimate": sum(readings[i] == "ham" for i in core),
                                  "by_what_the_text_offers": kinds_by_reading(*sub(core))},
        "second_look_triggers": {"all": trigger_table(gold, processed, flags, weights),
                                 "without_imc25": trigger_table(*keep(not_imc))},
        "note": "shares are weighted to the training pool; the classifier's opinion is out of fold",
    }
    return block, rows, processed, readings


def reviewer_block(rows, readings) -> dict:
    """The model's reading against the source's label, on candidates the earlier reviewer dropped and on those it kept."""

    dropped = reviewer_dropped()
    table = collections.Counter()
    for row, reading in zip(rows, readings):
        entry = dropped.get(text_key(row["text"]))
        if entry is not None:
            table[(entry["label"], reading)] += 1
    agree = sum(n for (label, reading), n in table.items() if label == reading)
    total = sum(table.values())
    kept_agree = kept_total = 0
    with open(artifact("evaluation", "transfer_209_predictions.jsonl"), encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            if record["gold"] != "ham":
                kept_total += 1
                kept_agree += record["systems"]["llm_judgement_alone"] == record["gold"]
    from scipy.stats import fisher_exact

    p = float(fisher_exact([[agree, total - agree], [kept_agree, kept_total - kept_agree]])[1]) if total else None
    return {"reviewed_candidates": 300, "dropped_by_reviewer": len(dropped),
            "dropped_by_source_label": _counts(entry["label"] for entry in dropped.values()),
            "dropped_and_already_cached": {"rows": total, "model_agrees_with_source_label": agree,
                                           "source_label_then_model_reading": {f"{a} -> {b}": n for (a, b), n in sorted(table.items())}},
            "kept_malicious": {"rows": kept_total, "model_agrees_with_source_label": kept_agree},
            "fisher_exact_p": p,
            "note": "the reviewer worked before any prediction existed and did not relabel; kept rows are the transfer set's malicious half"}


def held_out_block(name, cases, with_evidence, llm, second, registry) -> dict:
    texts = {case.case_id: case.text for case in cases}
    processed = llm_run.process(llm_run.held_out_items(texts, with_evidence=with_evidence), llm, plain=False,
                                registry=registry, log=lambda *_: None)
    if not all(p.facts.available and p.judgement.available for p in processed):
        raise SystemExit(f"{name}: messages with no cached model answer; this script never calls the model")
    gold = [case.label for case in cases]
    flags = np.array([o != "ham" for o in second.labels(processed)])
    block = trigger_table(gold, processed, flags)
    ham = np.array(gold) == "ham"
    doubt = np.array([signals.doubt_percent(p) for p in processed])
    read_legit = np.array([policy.judgement_label(p) == "ham" for p in processed])
    block["doubt_percent_legitimate_read_as_legitimate"] = sorted(int(d) for d in doubt[ham & read_legit])
    block["doubt_percent_malicious_read_as_legitimate"] = sorted(int(d) for d in doubt[~ham & read_legit])
    if name == "test_283":
        classifier = {}
        for variant, label in (("all", "trained on every source"), ("core", "trained without IMC25 and Munoz-Islam")):
            pred = [LABELS[j] for j in tfidf.load_final(variant)([case.text for case in cases]).argmax(axis=1)]
            classifier[label] = {g: _counts(p for p, case in zip(pred, cases) if case.label == g) for g in LABELS}
        block["text_classifier_alone_by_gold"] = classifier
    block["note"] = "replay of answers cached by the one v2 evaluation; a development figure, not a held-out result"
    return block


def run() -> dict:
    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    tag = llm_run.run_tag(llm)
    summary = combiner_mod.load_summary(tag)
    spent = llm.meter.spent()
    train, rows, processed, readings = train_block(llm, tag, registry, summary)
    results = {"schema": "detector.v3_investigation/1",
               "status": "development; cached answers only; not a held-out result",
               "training_subset": train,
               "reviewer_check": reviewer_block(rows, readings),
               "sets": {}}
    second = check.SecondOpinion(tag, registry)
    for name, loader, with_evidence in (("test_283", testsets.load_test_labelled, True),
                                        ("transfer_209", testsets.load_transfer_labelled, False)):
        results["sets"][name] = held_out_block(name, loader(REASON), with_evidence, llm, second, registry)
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    results["model_calls_made"] = 0
    OUT.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return results


def _print(results: dict) -> None:
    train = results["training_subset"]
    for name, block in train["model_reading_by_stratum"].items():
        print(f"  {name:16s} rows {block['rows']:4d}  read as legitimate {block['read_as']['ham']['share']:.3f}  "
              f"spam {block['read_as']['spam']['share']:.3f}  smishing {block['read_as']['smishing']['share']:.3f}")
    imc = train["imc25_smishing"]
    print(f"IMC25 smishing read as legitimate: {imc['read_as_legitimate']} of {imc['rows']}; with nothing in the text to hold "
          f"against them: {imc['read_as_legitimate_with_nothing_to_hold']['rows']}")
    review = results["reviewer_check"]
    print(f"reviewer-dropped candidates already cached: model agrees with the source label on "
          f"{review['dropped_and_already_cached']['model_agrees_with_source_label']} of {review['dropped_and_already_cached']['rows']}; "
          f"kept: {review['kept_malicious']['model_agrees_with_source_label']} of {review['kept_malicious']['rows']}")
    for name, table in (("training subset", train["second_look_triggers"]["all"]),
                        ("training subset without IMC25", train["second_look_triggers"]["without_imc25"]),
                        *results["sets"].items()):
        print(f"== {name}: read as legitimate {table['read_as_legitimate']}; AUC of doubt {table.get('auc_of_doubt_among_read_as_legitimate')}")
        for trigger, row in table["triggers"].items():
            lc, mc, q = row["legitimate_cleared"], row["malicious_cleared"], row["second_look"]
            print(f"   {trigger:48s} legit cleared {lc['rows']:4d}/{lc['of']:<4d} {lc['share']:.3f}   "
                  f"malicious cleared {mc['rows']:4d}/{mc['of']:<5d} {mc['share']:.3f}   second look {q['rows']:4d} {q['share']:.3f}")
    print(f"written {OUT}; model calls made: 0")


if __name__ == "__main__":
    _print(run())
