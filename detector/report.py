"""Render ``detector/REPORT.md`` from the committed manifests and, once it exists, the results file.

    py -m detector.report

Every number in the report is read from a file; none is typed in. Sections whose
inputs do not exist yet say so. No message text is written.
"""

from __future__ import annotations

import json

from .paths import ARTIFACTS, PACKAGE_ROOT

OUT = PACKAGE_ROOT / "REPORT.md"
MANIFESTS = PACKAGE_ROOT / "manifests"
RESULTS = PACKAGE_ROOT / "reports" / "results.json"
FINDINGS = PACKAGE_ROOT / "reports" / "findings.md"
V3_RESULTS = PACKAGE_ROOT / "reports" / "v3_dev.json"
V3_FINDINGS = PACKAGE_ROOT / "reports" / "v3_findings.md"
INVESTIGATION = PACKAGE_ROOT / "reports" / "v3_investigation.json"
INVESTIGATION_FINDINGS = PACKAGE_ROOT / "reports" / "v3_investigation.md"
V31_RESULTS = PACKAGE_ROOT / "reports" / "v31_confirmation.json"
V31_FINDINGS = PACKAGE_ROOT / "reports" / "v31_findings.md"
V31_BAR = PACKAGE_ROOT / "v3" / "v31.json"
EXTERNAL_RESULTS = PACKAGE_ROOT / "reports" / "external_test.json"
EXTERNAL_FINDINGS = PACKAGE_ROOT / "reports" / "external_findings.md"
EXTERNAL_MANIFEST = MANIFESTS / "external_manifest.json"
EXTERNAL_POSTHOC = PACKAGE_ROOT / "reports" / "external_posthoc.json"
DEV_BARS = PACKAGE_ROOT / "reports" / "dev_bars.json"
DEV_V32 = PACKAGE_ROOT / "reports" / "dev_v32.json"
DEV_PRIOR = PACKAGE_ROOT / "reports" / "dev_prior_external.json"
DEV_FINDINGS = PACKAGE_ROOT / "reports" / "dev_findings.md"
OUTSIDE2_RESULTS = PACKAGE_ROOT / "reports" / "outside2_test.json"
OUTSIDE2_FINDINGS = PACKAGE_ROOT / "reports" / "outside2_findings.md"
OUTSIDE2_MANIFEST = MANIFESTS / "outside2_manifest.json"
DEV_LIVE = PACKAGE_ROOT / "reports" / "dev_live.json"
DEV_LIVE_FINDINGS = PACKAGE_ROOT / "reports" / "dev_live_findings.md"
OUTSIDE3_MANIFEST = MANIFESTS / "outside3_manifest.json"
OUTSIDE3_LABELLING = MANIFESTS / "outside3_labelling_manifest.json"
OUTSIDE3_RESULTS = PACKAGE_ROOT / "reports" / "outside3_test.json"
OUTSIDE3_FREEZE = PACKAGE_ROOT / "outside3" / "FREEZE_OUTSIDE3.json"
OUTSIDE3_FINDINGS = PACKAGE_ROOT / "reports" / "outside3_findings.md"


def _load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _row(cells) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def _table(header: list, rows: list[list]) -> list[str]:
    return [_row(header), _row(["---"] * len(header)), *(_row(r) for r in rows), ""]


def _f(value, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _ci(block, name: str) -> str:
    ci = (block.get("ci95") or {}).get(name)
    return f"{_f(block.get(name))} [{_f(ci[0])}, {_f(ci[1])}]" if ci else _f(block.get(name))


SYSTEM_NAMES = [
    ("detector", "Detector (primary operating point)"),
    ("detector@spec0.9", "Detector, 0.90 training-specificity point"),
    ("detector@spec0.98", "Detector, 0.98 training-specificity point"),
    ("adopted_p0", "Adopted P0 (earlier study)"),
    ("frozen_p0", "Frozen P0 (earlier study)"),
    ("adopted_p1", "Adopted P1 (earlier study)"),
    ("plain_llm", "Same model, plain prompt, message only"),
    ("llm_judgement_alone", "Same model, evidence packet, judgement alone"),
    ("tfidf_baseline", "TF-IDF + logistic regression"),
    ("transformer_alone", "Fine-tuned transformer alone"),
    ("ablation_no_rules", "Ablation: no rules"),
    ("ablation_no_llm_features", "Ablation: no model features in the combiner"),
    ("llm_free", "Ablation: no model anywhere"),
    ("ablation_no_transformer", "Ablation: no transformer"),
    ("ablation_no_judgement", "Ablation: no judgement feature"),
    ("ablation_no_extended_sources", "Ablation: no Munoz-Islam / IMC25 training data"),
]


def _systems_table(block: dict, view: str, mask: str) -> list[str]:
    rows = []
    for key, name in SYSTEM_NAMES:
        system = block["systems"].get(key, {}).get(mask)
        if not system or view not in system:
            continue
        m = system[view]
        rows.append([name, f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}", _ci(m, "recall"), _ci(m, "specificity"),
                     _ci(m, "balanced_accuracy"), _ci(m, "mcc"), system.get("no_answer", 0)])
    return _table(["System", "TP/FP/FN/TN", "Recall", "Specificity", "Balanced accuracy", "MCC", "No answer"], rows)


def _paired_table(block: dict, mask: str) -> list[str]:
    rows = []
    for key, name in SYSTEM_NAMES:
        pair = block["paired"].get(f"detector_vs_{key}", {}).get(mask)
        if not pair:
            continue
        test, delta = pair["mcnemar_exact"], pair.get("difference_a_minus_b") or {}
        ba = delta.get("balanced_accuracy") or {}
        ci = ba.get("ci")
        rows.append([name, pair["n"], test["only_a_correct"], test["only_b_correct"], f"{test['p_value']:.4f}",
                     f"{_f(ba.get('difference'))} [{_f(ci[0])}, {_f(ci[1])}]" if ci else _f(ba.get("difference"))])
    return _table(["Detector against", "n", "Only detector right", "Only the other right", "McNemar exact p",
                   "Balanced accuracy difference [95% CI]"], rows)


HEADLINE_SYSTEMS = ("detector", "adopted_p0", "plain_llm", "llm_judgement_alone", "tfidf_baseline")


SHORT_NAMES = {"adopted_p0": "adopted P0", "plain_llm": "the plain prompt"}


def _verdict(pair: dict, other: str) -> str:
    """What the exact McNemar test supports at 0.05, in plain words."""

    test = pair["mcnemar_exact"]
    if test["p_value"] >= 0.05:
        return "not significant at 0.05"
    return "in favour of the detector" if test["only_a_correct"] > test["only_b_correct"] else f"in favour of {other}"


def _headline(results: dict) -> list[str]:
    """The pre-specified primary comparison and the comparison with the plain prompt, in a few lines."""

    names, sets = dict(SYSTEM_NAMES), results["sets"]
    lines = ["## Headline", "",
             "Binary view (spam counted as malicious), primary operating point. Balanced accuracy is given with its 95% "
             "bootstrap interval.", ""]
    rows = []
    for key, title, mask in (("test_283", "The 283, matched 267", "matched_267"), ("transfer_209", "Transfer 209", "all")):
        block = sets.get(key)
        for system in HEADLINE_SYSTEMS if block else ():
            m = ((block["systems"].get(system) or {}).get(mask) or {}).get("binary")
            if m:
                rows.append([title, names[system], f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}", _f(m["recall"]),
                             _f(m["specificity"]), _ci(m, "balanced_accuracy"), _f(m.get("mcc"))])
    lines += _table(["Set", "System", "TP/FP/FN/TN", "Recall", "Specificity", "Balanced accuracy", "MCC"], rows)
    for key, title, mask, others in (("test_283", "the 283 (matched 267)", "matched_267", ("adopted_p0", "plain_llm")),
                                     ("transfer_209", "the transfer 209", "all", ("plain_llm",))):
        block = sets.get(key)
        for other in others if block else ():
            pair = (block["paired"].get(f"detector_vs_{other}") or {}).get(mask)
            if not pair:
                continue
            test, ba = pair["mcnemar_exact"], (pair.get("difference_a_minus_b") or {}).get("balanced_accuracy") or {}
            ci, name = ba.get("ci"), SHORT_NAMES[other]
            primary = " (the primary comparison fixed in the analysis plan)" if (key, other) == ("test_283", "adopted_p0") else ""
            interval = ""
            if ci:
                interval = (f" [{_f(ci[0])}, {_f(ci[1])}]; the interval "
                            f"{'excludes' if ci[0] > 0 or ci[1] < 0 else 'includes'} zero")
            lines.append(f"- **Detector against {name}, {title}**{primary}: only the detector right on "
                         f"{test['only_a_correct']} messages, only {name} right on {test['only_b_correct']}; exact McNemar "
                         f"p = {test['p_value']:.4f}, {_verdict(pair, name)}. Balanced accuracy difference "
                         f"{_f(ba.get('difference'))}{interval}.")
    lines += ["", "McNemar's test compares raw accuracy. Most of the 283 is malicious, so a system that flags nearly everything "
              "loses little accuracy there; the balanced-accuracy difference is the fairer summary.", ""]
    return lines


V3_SETS = (("train_subset", "Training subset, out of fold"), ("test_283", "The 283, replay"), ("transfer_209", "Transfer 209, replay"))
V3_SYSTEMS = (("v2_detector", "v2 (the frozen detector)"), ("v3", "v3"), ("v3.1", "v3.1 (model's doubt, added later)"),
              ("judgement_decides_outright", "Judgement decides outright"))
V3_OUTCOMES = ("legitimate", "second look", "spam", "smishing")


def _v3_section(v3: dict) -> list[str]:
    """The development re-score of the v3 decision layer. Never a held-out result."""

    def cell(rate: dict, weighted: bool) -> str:
        if rate["share"] is None:
            return "n/a"
        return f"{rate['share']:.3f}" if weighted else f"{rate['rows']} of {rate['of']}"

    lines = ["## After the evaluation: decision layer v3 (development)", "",
             "Built after the one evaluation, in `detector/v3/`, without touching the frozen code. The model's judgement decides "
             "the outcome. A rule can only raise it to smishing. The text classifier (the combiner already fitted without the "
             "transformer) can only send a message the model read as legitimate to a new outcome, *second look*. Every "
             "explanation opens with what the outcome rests on.", "",
             "**These are development numbers, not a held-out result.** They come from `py -m detector.v3.devscore`, which "
             f"replays cached model answers and made {v3.get('model_calls_made', 0)} model calls. v3 is not covered by "
             "`FREEZE.json`, and it was designed after both held-out sets had been seen.", "",
             "Training rows are weighted shares (the subset's sampling weights); held-out rows are message counts.", ""]
    rows = []
    for key, title in V3_SETS:
        block = v3["sets"].get(key)
        for system, name in V3_SYSTEMS if block else ():
            if system not in block["systems"]:
                continue
            m = block["systems"][system]
            w = m["weighted"]
            rows.append([title, name, cell(m["malicious_cleared"], w), cell(m["legitimate_cleared"], w),
                         cell(m["legitimate_labelled_malicious"], w), cell(m["second_look"], w),
                         cell(m["smishing_called_smishing"], w), cell(m["smishing_outcome_is_smishing"], w)])
    lines += _table(["Set", "System", "Malicious cleared", "Legitimate cleared", "Legitimate labelled malicious",
                     "Sent to second look", "Smishing labelled smishing", "\"Smishing\" outcomes that are smishing"], rows)
    lines += ["Where each kind of message ends up under v3:", ""]
    rows = []
    for key, title in V3_SETS:
        block = v3["sets"].get(key)
        if not block:
            continue
        m = block["systems"]["v3"]
        for label, plain in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
            values = m["by_gold"][label] if m["weighted"] else m["counts"][label]
            rows.append([title, plain, m["by_gold"][label]["rows"],
                         *(_f(values[o]) if m["weighted"] else values[o] for o in V3_OUTCOMES)])
    lines += _table(["Set", "True label", "Messages", "Cleared", "Second look", "Flagged spam", "Flagged smishing"], rows)
    for key, title in V3_SETS[1:]:
        block = v3["sets"].get(key)
        binary = block and block["systems"]["v3"].get("binary")
        if not binary:
            continue
        flagged, cleared = binary["second_look_counts_as_flagged"], binary["second_look_counts_as_cleared"]
        check = block.get("replay_check") or {}
        differences = sum(v for k, v in check.items() if k != "messages")
        lines.append(f"- **{title}, binary view.** Counting second look as flagged: recall {_f(flagged['recall'])}, specificity "
                     f"{_f(flagged['specificity'])}, balanced accuracy {_ci(flagged, 'balanced_accuracy')}. Counting it as "
                     f"cleared: {_f(cleared['recall'])}, {_f(cleared['specificity'])}, {_ci(cleared, 'balanced_accuracy')}. "
                     f"The replay differs from the saved evaluation on {differences} of {check.get('messages', block['n'])} messages.")
    grounded = sum(b["grounding"]["grounded_factual_statements"] for b in v3["sets"].values())
    factual = sum(b["grounding"]["factual_statements"] for b in v3["sets"].values())
    lines += ["", f"Across the three sets, {grounded:,} of {factual:,} factual statements in v3's explanations can be re-checked "
              "against the message or the registry.", ""]
    if V3_FINDINGS.exists():
        lines += [V3_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


INVESTIGATION_SETS = (("train", "Training subset"), ("train_core", "Training subset without IMC25"),
                      ("test_283", "The 283, replay"), ("transfer_209", "Transfer 209, replay"))
INVESTIGATION_TRIGGERS = (("text classifier (v3)", "Text classifier (v3)"), ("model's doubt >= 5%", "Model's doubt of 5% or more"),
                          ("model's doubt >= 10%", "Model's doubt of 10% or more"),
                          ("nothing (the judgement decides outright)", "Nothing (judgement decides outright)"))


def _investigation_section(inv: dict) -> list[str]:
    """Why the model reads IMC25 smishing as legitimate, from cached answers. Development, never a held-out result."""

    train = inv["training_subset"]
    lines = ["## Why the model reads IMC25 smishing as legitimate (investigation)", "",
             "From `py -m detector.v3.investigate`: cached answers only, "
             f"{inv.get('model_calls_made', 0)} model calls. Development figures, not a held-out result.", "",
             "How the model read each group of training messages (weighted shares):", ""]
    names = {"ham/hard": "Legitimate, hand-written", "ham/other": "Legitimate, other", "smishing/core": "Smishing, other sources",
             "smishing/imc25": "Smishing, IMC25", "spam/core": "Spam, other sources", "spam/imc25": "Spam, IMC25"}
    lines += _table(["Group", "Rows", "Read as legitimate", "Read as spam", "Read as smishing"],
                    [[names.get(key, key), block["rows"], *(_f(block["read_as"][label]["share"]) for label in ("ham", "spam", "smishing"))]
                     for key, block in train["model_reading_by_stratum"].items()])
    lines += ["Smishing rows by what the text itself offers a reader, and how many of them the model read as legitimate:", ""]
    imc, core = train["imc25_smishing"]["by_what_the_text_offers"], train["other_source_smishing"]["by_what_the_text_offers"]
    cell = lambda counts: f"{counts['ham']} of {sum(counts.values())}"
    lines += _table(["What the text offers", "IMC25 smishing", "Smishing from other sources"],
                    [[kind.capitalize(), cell(imc[kind]), cell(core[kind])] for kind in imc])
    lines += ["Which signal should send a message the model read as legitimate to second look. Training rows are weighted "
              "shares; the two held-out sets are message counts from a replay.", ""]
    tables = {"train": train["second_look_triggers"]["all"], "train_core": train["second_look_triggers"]["without_imc25"],
              **inv["sets"]}
    rows = []
    for key, title in INVESTIGATION_SETS:
        counts = key.startswith("t") and not key.startswith("train")
        for trigger, name in INVESTIGATION_TRIGGERS:
            r = tables[key]["triggers"][trigger]
            show = (lambda rate: f"{rate['rows']} of {rate['of']}") if counts else (lambda rate: _f(rate["share"]))
            rows.append([title, name, show(r["legitimate_cleared"]), show(r["malicious_cleared"]), show(r["second_look"])])
    lines += _table(["Set", "Trigger for second look", "Legitimate cleared", "Malicious cleared", "Sent to second look"], rows)
    if INVESTIGATION_FINDINGS.exists():
        lines += [INVESTIGATION_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


V31_SYSTEMS = (("v3.1", "v3.1"), ("v3", "v3 (classifier)"), ("judgement_decides_outright", "Judgement decides outright"))
V31_GROUPS = (("ham/link", "Legitimate, with a readable link"), ("ham/smishx", "Legitimate, SmishX file"),
              ("ham/other", "Legitimate, other"), ("smishing/core", "Smishing, intact text"),
              ("smishing/imc25", "Smishing, IMC25"), ("spam/imc25", "Spam, IMC25"))
V31_WEIGHTED = (("legitimate_cleared", "Legitimate cleared"), ("legitimate_labelled_malicious", "Legitimate labelled malicious"),
                ("second_look_outside_imc25", "Second look, outside IMC25"), ("imc25_malicious_cleared", "IMC25 malicious cleared"),
                ("second_look_all_fresh", "Second look, all fresh messages"))


def _share_ci(rate: dict) -> str:
    if rate.get("share") is None:
        return "n/a"
    ci = rate.get("ci95")
    return f"{rate['share']:.3f}" + (f" [{ci[0]:.3f}, {ci[1]:.3f}]" if ci else "")


def _count_ci(rate: dict) -> str:
    if not rate.get("of"):
        return "n/a"
    ci = rate.get("ci95")
    return f"{rate['rows']} of {rate['of']} ({rate['share']:.3f}" + (f" [{ci[0]:.3f}, {ci[1]:.3f}])" if ci else ")")


def _v31_section(conf: dict, bar: dict | None) -> list[str]:
    """The confirmation run of v3.1 on fresh messages: pass marks fixed beforehand, one paid pass."""

    run, messages = conf.get("run") or {}, conf["messages"]
    lines = ["## v3.1: the model's own doubt, confirmed on fresh messages", "",
             "v3.1 drops the text classifier. The judgement decides; a rule can raise the outcome to smishing; a message the model "
             f"read as legitimate is cleared only when the share it left for \"not legitimate\" is under {conf['clear_below']}%. "
             "At or over that bar the message goes to second look."
             + (f" The bar follows the v2 plan's convention (the lowest whole percentage at which "
                f"{bar['target_legitimate_cleared']:.0%} of the training subset's legitimate messages are cleared) and was set "
                "from the training subset only." if bar else ""), "",
             f"The run used {messages['fresh']:,} messages the model had never been asked about, drawn from the training pool and "
             "only from template families with no member in the training subset, plus "
             f"{messages['reviewer_dropped']} candidates the earlier project's reviewer had dropped. The messages, the bar, the "
             "three systems and the pass marks were fixed in `v3/CONFIRMATION_PLAN.md` and hashed in `v3/FREEZE_V31.json` before "
             "the first call."
             + (f" One paid pass: {run['paid_calls']:,} calls, ${run['spend_usd']:.2f} (total ${run['spend_total_usd']:.2f} of the "
                f"${run['cap_usd']:.0f} cap)." if run else ""), "",
             "**What this is and is not.** It is the first result on messages the design had not seen. The messages come from the "
             "same sources as the training data, so it is not a test on a new kind of message, and it holds no legitimate notice "
             "of the kind found in the 283.", ""]
    if not conf.get("complete", True):
        lines += [f"**The run is incomplete:** messages without a usable answer: {conf['without_a_usable_answer']}.", ""]
    lines += [f"**Pass marks met: {conf['claims_met']} of {conf['claims_total']}.**", ""]
    lines += _table(["", "Claim", "Pass mark", "Observed", "Met"],
                    [[c["id"], c["name"], c["pass_mark"], _f(c["observed"]), "n/a" if c["met"] is None else ("yes" if c["met"] else "**no**")]
                     for c in conf["claims"]])
    lines += ["Where each group of fresh messages ends up (count, share and Wilson 95% interval for \"cleared\"):", ""]
    rows = []
    for key, title in V31_GROUPS:
        block = conf["by_stratum"].get(key)
        for system, name in V31_SYSTEMS if block else ():
            m = block["systems"][system]
            rows.append([title, block["rows"], name, _count_ci(m["cleared"]), m["second_look"]["rows"], m["labelled_malicious"]["rows"]])
    lines += _table(["Group", "Messages", "System", "Cleared", "Second look", "Labelled spam or smishing"], rows)
    lines += ["Weighted to the part of the pool the groups were drawn from (bootstrap 95% interval):", ""]
    lines += _table(["Measure", *(name for _, name in V31_SYSTEMS)],
                    [[title, *(_share_ci(conf["weighted"][system][key]) for system, _ in V31_SYSTEMS)] for key, title in V31_WEIGHTED])
    lines += ["v3.1 against v3 on the same messages. \"Right\" means cleared for a legitimate message and not cleared for a "
              "malicious one (exact McNemar):", ""]
    names = dict(V31_GROUPS) | {"all legitimate": "All legitimate"}
    lines += _table(["Group", "Messages", "Only v3.1 right", "Only v3 right", "p"],
                    [[names.get(key, key), row["rows"], row["only_v3.1_right"], row["only_v3_right"],
                      f"{row['p_value']:.4f}" if row["p_value"] >= 0.0001 else "< 0.0001"]
                     for key, row in conf["v3.1_against_v3"].items()])
    imc = conf["imc25_smishing"]
    lines += ["Fresh IMC25 smishing by what the text itself offers a reader:", ""]
    lines += _table(["What the text offers", "Messages", "Read as legitimate", "Cleared by v3.1", "Cleared by v3"],
                    [[kind.capitalize(), row["rows"], row["read_as_legitimate"], row["cleared_v3.1"], row["cleared_v3"]]
                     for kind, row in imc["by_what_the_text_offers"].items()])
    reviewer, stability = conf["reviewer_dropped"], conf["stability"]
    p = reviewer.get("fisher_exact_p")
    lines += [f"- **Reviewer-dropped candidates.** The model's reading is the source's label for "
              f"{_count_ci(reviewer['model_agrees_with_source_label'])} of them, against {_count_ci(reviewer['kept_malicious'])} "
              f"of the candidates the reviewer kept (Fisher's exact test, p {'< 0.001' if p is not None and p < 0.001 else '= ' + _f(p)}). "
              "Source label then model reading: "
              + ", ".join(f"{pair.replace('ham', 'legitimate')}: {n}" for pair, n in reviewer["source_label_then_model_reading"].items()) + "."]
    if stability.get("both_answered"):
        shift = stability["doubt_shift_percent"]
        changes = ", ".join(f"{pair}: {n}" for pair, n in stability["changes"].items()) or "none"
        lines += [f"- **Asked twice.** Of {stability['both_answered']} messages whose judgement was requested a second time, the label "
                  f"was the same for {_count_ci(stability['same_reading'])} and v3.1's outcome was the same for "
                  f"{_count_ci(stability['same_v3.1_outcome'])}. Changes: {changes}. The doubt moved by a median of "
                  f"{shift['median']:.0f} points (90th percentile {shift['p90']:.0f}, largest {shift['max']:.0f})."]
    grounding = conf.get("grounding_v3.1") or {}
    if grounding.get("factual_statements"):
        lines += [f"- **Explanations.** {grounding['grounded']:,} of {grounding['factual_statements']:,} factual statements in v3.1's "
                  "explanations can be re-checked against the message or the registry."]
    basis = conf.get("basis_counts_v3.1") or {}
    if basis:
        lines += ["- **What the fresh outcomes rest on.** " + "; ".join(f"{name}: {n:,}" for name, n in basis.items()) + "."]
    lines += [f"- **Answers.** Messages without a usable answer: facts {conf['without_a_usable_answer']['facts']}, judgement "
              f"{conf['without_a_usable_answer']['judgement']}.", ""]
    if V31_FINDINGS.exists():
        lines += [V31_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


EXTERNAL_GROUPS = (("legit/revised_indian", "Legitimate, India (hand label)"),
                   ("legit/hf_registered_sender", "Legitimate, India (named sender, model's flag)"),
                   ("legit/exais", "Legitimate, Nigeria (hand label)"),
                   ("spam/revised_indian", "Spam, India"), ("smishing/ncsu", "Smishing, gateway file"))
EXTERNAL_POOLED = (("all_legitimate", "All legitimate"), ("hand_labelled_legitimate", "Hand-labelled legitimate"))
READINGS = (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing"), ("no answer", "no answer"))


def _p(value: float) -> str:
    return f"{value:.4f}" if value >= 0.0001 else "< 0.0001"


def _external_section(ext: dict, manifest: dict | None) -> list[str]:
    """v3.1 on messages from outside every source used so far: pass marks fixed beforehand, one paid pass."""

    run = ext.get("run") or {}
    strata = (manifest or {}).get("strata", {})
    lines = ["## v3.1 on messages from outside every source used so far", "",
             f"v3.1 was scored, unchanged, on {ext['messages']:,} messages that share no template family with any training-source "
             "row, the 283, the transfer 209 or the reviewer-dropped candidates. The legitimate messages and the spam come from "
             "three public files found by an online search (received in India and Nigeria); the smishing comes from the gateway "
             "file, which had never been trained on or sent to the model. Every message is in English, shows a readable link, and "
             "is the only one drawn from its template family. The messages, the three systems and the pass marks were fixed in "
             "`external/PLAN.md` and hashed in `external/FREEZE_EXTERNAL.json` before the first call."
             + (f" One paid pass: {run['paid_calls']:,} calls, ${run['spend_usd']:.2f} of the ${run['approved_usd']:.0f} approved "
                f"for it (total ${run['spend_total_usd']:.2f} of the ${run['cap_usd']:.0f} cap)." if run else ""), "",
             "**What this is and is not.** It is the first result on a kind of legitimate message the design had not seen: "
             "notices with links from organisations the registry does not know. The labels are the sources' own and were not "
             "reviewed here; in these files \"ham\" means \"not spam\" and includes promotional texts. The legitimate and the "
             "smishing messages come from different places, so a gap between them does not measure how well one inbox is sorted. "
             "No message is North American, so the figure for the 283's notices stays a development figure.", ""]
    if strata:
        lines += ["How the messages were chosen (counts of messages; no message was read to choose it):", ""]
        lines += _table(["Group", "Passes the source's rule", "In English", "With a readable link", "Distinct texts",
                         "After the overlap screen", "Families", "Drawn"],
                        [[title, *(f"{strata[key].get(field, 0):,}" for field in
                                   ("by_source_rule", "in_english", "with_readable_link", "distinct_texts", "eligible_messages",
                                    "eligible_families", "sampled"))] for key, title in EXTERNAL_GROUPS if key in strata])
    if not ext.get("complete", True):
        lines += [f"**The run is incomplete:** messages without a usable answer: {ext['without_a_usable_answer']}.", ""]
    lines += [f"**Pass marks met: {ext['claims_met']} of {ext['claims_total']}.**", ""]
    lines += _table(["", "Claim", "Pass mark", "Observed", "Met"],
                    [[c["id"], c["name"], c["pass_mark"], _p(c["observed"]) if c["id"] == "E2" and c["observed"] is not None else _f(c["observed"]),
                      "n/a" if c["met"] is None else ("yes" if c["met"] else "**no**")] for c in ext["claims"]])
    blocks = [(title, ext["by_stratum"].get(key)) for key, title in EXTERNAL_GROUPS] + [(title, ext.get(key)) for key, title in EXTERNAL_POOLED]
    lines += ["Where each group ends up (count, share and Wilson 95% interval for \"cleared\"):", ""]
    rows = []
    for title, block in blocks:
        for system, name in V31_SYSTEMS if block else ():
            m = block["systems"][system]
            rows.append([title, block["rows"], name, _count_ci(m["cleared"]), m["second_look"]["rows"], m["labelled_spam"]["rows"],
                         m["labelled_smishing"]["rows"]])
    lines += _table(["Group", "Messages", "System", "Cleared", "Second look", "Labelled spam", "Labelled smishing"], rows)
    lines += ["How the model read each group, and what v3's text classifier said:", ""]
    lines += _table(["Group", "Messages", *(f"Read as {name}" for _, name in READINGS[:3]), *(f"Classifier: {name}" for _, name in READINGS[:3])],
                    [[title, block["rows"], *(block["read_as"].get(key, 0) for key, _ in READINGS[:3]),
                      *(block["classifier_says"].get(key, 0) for key, _ in READINGS[:3])] for title, block in blocks if block])
    lines += ["v3.1 against v3 on the same messages. \"Right\" means cleared for a legitimate message and not cleared for a "
              "malicious one (exact McNemar):", ""]
    names = dict(EXTERNAL_GROUPS) | {"all legitimate": "All legitimate", "hand-labelled legitimate": "Hand-labelled legitimate"}
    lines += _table(["Group", "Messages", "Only v3.1 right", "Only v3 right", "p"],
                    [[title, row["rows"], row["only_v3.1_right"], row["only_v3_right"], _p(row["p_value"])]
                     for key, title in names.items() for row in [ext["v3.1_against_v3"].get(key)] if row])
    lines += ["Legitimate messages by the kind of link they carry:", ""]
    lines += _table(["Link", "Messages", "Cleared by v3.1", "Cleared by v3"],
                    [[kind.capitalize(), row["rows"], row["cleared_v3.1"], row["cleared_v3"]]
                     for kind, row in sorted(ext["legitimate_by_link"].items(), key=lambda item: -item[1]["rows"])])
    doubt, stability = ext["doubt_on_legitimate"], ext["stability"]
    if doubt["legitimate_read_as_legitimate"]:
        lines += [f"- **The model's doubt.** Of the {doubt['legitimate_read_as_legitimate']} legitimate messages the model read as "
                  f"legitimate, {doubt['under_the_bar']} were under the {ext['clear_below']}% bar and were cleared. Doubt in percent, "
                  "number of messages: " + ", ".join(f"{band}: {doubt['histogram'][band]}" for band in ("0-2", "3-5", "6-10", "11-20", "21+"))
                  + f" (median {doubt['median_doubt_percent']:.0f})."]
    if stability.get("both_answered"):
        shift = stability["doubt_shift_percent"]
        changes = ", ".join(f"{pair}: {n}" for pair, n in stability["changes"].items()) or "none"
        lines += [f"- **Asked twice.** Of {stability['both_answered']} messages whose judgement was requested a second time, the label "
                  f"was the same for {_count_ci(stability['same_reading'])} and v3.1's outcome was the same for "
                  f"{_count_ci(stability['same_v3.1_outcome'])}. Changes: {changes}. The doubt moved by a median of "
                  f"{shift['median']:.0f} points (90th percentile {shift['p90']:.0f}, largest {shift['max']:.0f})."]
    grounding = ext.get("grounding_v3.1") or {}
    if grounding.get("factual_statements"):
        lines += [f"- **Explanations.** {grounding['grounded']:,} of {grounding['factual_statements']:,} factual statements in v3.1's "
                  "explanations can be re-checked against the message or the registry."]
    verdicts = ext.get("rule_verdicts") or {}
    if verdicts:
        lines += ["- **Rule verdicts** (group: verdict, messages). " + "; ".join(f"{name}, {n}" for name, n in verdicts.items()) + "."]
    lines += [f"- **Answers.** Messages without a usable answer: facts {ext['without_a_usable_answer']['facts']}, judgement "
              f"{ext['without_a_usable_answer']['judgement']}.", ""]
    posthoc = _load(EXTERNAL_POSTHOC)
    if posthoc:
        lines += _external_posthoc(posthoc)
    if EXTERNAL_FINDINGS.exists():
        lines += [EXTERNAL_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


def _external_posthoc(posthoc: dict) -> list[str]:
    """Breakdowns computed after the external test's result was known. None was in the plan."""

    bar_name = lambda row: ("no bar (judgement decides)" if row["clear_below"] is None
                            else f"{row['clear_below']}%" + (" (the frozen bar)" if row["clear_below"] == posthoc["frozen_clear_below"] else ""))
    n = posthoc["messages"]
    lines = ["**Post hoc: other bars.** Computed after the result was known, from the same cached answers; not in the plan. "
             "A bar chosen from these tables would be tuned on these messages and would need fresh ones to confirm. "
             "Messages cleared on this test, by the bar for the model's doubt:", ""]
    lines += _table(["Cleared when the doubt is under", f"Legitimate (of {n['legitimate']})", f"Spam (of {n['spam']})",
                     f"Smishing (of {n['smishing']})"],
                    [[bar_name(row), row["legitimate_cleared"], row["spam_cleared"], row["smishing_cleared"]] for row in posthoc["by_bar"]])
    earlier = posthoc.get("confirmation_run_messages")
    if earlier:
        m = earlier["messages"]
        columns = (("legitimate, with a link", "Legitimate with a link"), ("legitimate, without a link", "Legitimate, no link"),
                   ("smishing_intact_text, with a link", "Intact-text smishing with a link"),
                   ("smishing_intact_text, without a link", "Intact-text smishing, no link"),
                   ("smishing_imc25, with a link", "IMC25 smishing with a link tag"), ("smishing_imc25, without a link", "IMC25 smishing, no link"))
        lines += ["The same bars on the confirmation run's fresh messages (from the training sources), also post hoc:", ""]
        lines += _table(["Cleared when the doubt is under", *(f"{title} (of {m[key]})" for key, title in columns)],
                        [[bar_name(row), *(row[key] for key, _ in columns)] for row in earlier["cleared_by_bar"]])
    by_link = posthoc["legitimate_by_link"]
    lines += ["Post hoc, legitimate messages of this test by the kind of link: how the model read them and where v3.1 put them:", ""]
    lines += _table(["Link", "Messages", "Read as legitimate", "Read as spam", "Read as smishing", "Cleared", "Second look"],
                    [[kind.capitalize(), row["messages"], row["read_as"].get("ham", 0), row["read_as"].get("spam", 0),
                      row["read_as"].get("smishing", 0), row["v3.1_outcome"].get("legitimate", 0), row["v3.1_outcome"].get("second look", 0)]
                     for kind, row in sorted(by_link.items(), key=lambda item: -item[1]["messages"])])
    return lines


DEV_SETS = (("test_283", "The 283"), ("transfer_209", "Transfer 209"), ("confirmation_fresh", "Confirmation run's fresh messages"),
            ("external", "Outside messages"))
DEV_PRIOR_NAMES = (("frozen_p0", "Frozen P0, text only (gpt-4o)"), ("adopted_p0", "Adopted P0, text only (gpt-4o)"),
                   ("adopted_p1", "Adopted P1, text only (gpt-4o)"),
                   ("adopted_p0_same_model", "Adopted P0's prompt on the detector's model, text only"), ("v3.1", "v3.1"), ("v3.2", "v3.2"),
                   ("v3.2b", "v3.2b"), ("v3.2b, verified under 21% doubt", "v3.2b, verified under 21% doubt"),
                   ("judgement alone", "Judgement alone, no bar"))


def _cell(block: dict) -> str:
    return f"{block['cleared']} of {block['of']}"


def _p_is(value: float) -> str:
    """'p = 0.0123', or 'p < 0.0001' for a value too small to print."""

    shown = _p(value)
    return f"p {shown}" if shown.startswith("<") else f"p = {shown}"


def _dev_section(dev_bars: dict | None, dev_v32: dict | None, dev_prior: dict | None) -> list[str]:
    """Work done after the external test's result was known. Development figures only."""

    lines = ["## After the external test: three attempts to do better (development only)", "",
             "Everything in this section was done after the external test's result was known, on sets the design had already "
             "seen. None of it is a held-out result and none of it changes a frozen file. \"Cleared\" means the outcome "
             "\"legitimate\"; a spam or smishing message that is cleared is a miss.", ""]
    bar_name = lambda bar: "no bar (judgement decides)" if bar is None else f"{bar}%"
    if dev_bars:
        frozen = dev_bars["frozen_clear_below"]
        matched = dev_bars["sets"]["test_283"]["matched_267"]
        lines += ["### 1. Another bar for the model's doubt", "",
                  f"`py -m detector.dev.bars`, no model call. v3.1 clears a message the model read as legitimate only when its "
                  f"doubt is under {frozen}%. The matched 267 of the 283, under other bars, beside the earlier study's two systems:", ""]
        scores = lambda block: [_f(block["binary"][k]) for k in ("precision", "recall", "f1")] if "binary" in block else ["", "", ""]
        versus = lambda row, system: (f"{row['against'][system]['only_ours_right']} / {row['against'][system]['only_theirs_right']}, "
                                      f"{_p_is(row['against'][system]['p_value'])}") if "against" in row else ""
        rows = [[name, _cell(block["legitimate"]), _cell(block["spam"]), _cell(block["smishing"]), *scores(block), "", ""]
                for name, block in (("Adopted P0 (earlier study)", matched["earlier_systems"]["adopted_p0"]),
                                    ("Adopted P1 (earlier study)", matched["earlier_systems"]["adopted_p1"]))]
        rows += [[("Judgement alone, no bar" if row["clear_below"] is None else f"v3.1 with the bar at {row['clear_below']}%")
                  + (" (frozen)" if row["clear_below"] == frozen else ""),
                  _cell(row["legitimate"]), _cell(row["spam"]), _cell(row["smishing"]), *scores(row),
                  versus(row, "adopted_p0"), versus(row, "adopted_p1")] for row in matched["one_bar"]]
        lines += _table(["System", "Legitimate cleared", "Spam cleared", "Smishing cleared", "Precision", "Recall", "F1",
                         "Against adopted P0", "Against adopted P1"], rows)
        lines += ["The last two columns: messages only this row got right, messages only the earlier system got right, and the exact "
                  "McNemar p. Spam counts as malicious; anything not cleared counts as flagged.", ""]
        ext, conf = dev_bars["sets"]["external"], dev_bars["sets"]["confirmation_fresh"]
        train = dev_bars.get("training_subset_by_link", {}).get("with a link")
        header = ["Bar", "Outside: legitimate", "Outside: spam", "Outside: smishing", "Confirmation: legitimate", "Confirmation: smishing"]
        if train:
            header.append("Training, with a link: smishing")
        rows = []
        for i, row in enumerate(ext["one_bar"]):
            cells = [bar_name(row["clear_below"]), _cell(row["legitimate"]), _cell(row["spam"]), _cell(row["smishing"]),
                     _cell(conf["one_bar"][i]["legitimate"]), _cell(conf["one_bar"][i]["smishing"])]
            if train:
                match = [r for r in train["cleared_by_bar"] if r["clear_below"] == row["clear_below"]]
                cells.append(_cell(match[0]["smishing"]) if match else "")
            rows.append(cells)
        lines += ["The same bars on the other sets (cleared):", ""]
        lines += _table(header, rows)
        if train:
            lines += [f"The training subset holds {train['messages']['legitimate']['of']} legitimate messages with a link. v3.1's own "
                      f"convention (the lowest bar that clears 95% of the legitimate training messages) gives "
                      f"{'no bar' if train['bar_by_the_convention']['0.95'] is None else str(train['bar_by_the_convention']['0.95']) + '%'} "
                      f"for them, so a separate bar for messages with a link cannot be set from the training data.", ""]
    if dev_v32:
        org = dev_v32["organisations"]
        lines += ["### 2. v3.2: is the link on the named organisation's own domain?", "",
                  f"`py -m detector.dev.v32`. The rule was written down and committed before any lookup (`dev/V32_DESIGN.md`). "
                  f"The messages name {org['names']} organisations; {org['from_the_frozen_registry']} are in the frozen registry, and "
                  f"the model was asked once for each of the other {org['looked_up']}, shown the name and nothing else "
                  f"(${dev_v32['lookup_cost_usd']:.2f}). {org['with_a_list']} got a list of domains. A message read as legitimate is "
                  f"then cleared when every link is on the list (verified), held when a link is not (elsewhere), and left to the "
                  f"{dev_v32['frozen_clear_below']}% bar otherwise.", ""]
        rows = []
        for key, title in DEV_SETS:
            for system, block in dev_v32["sets"][key]["systems"].items():
                by = block["by_label"]
                total = lambda label: sum(by[label].values())
                rows.append([title, system, f"{by['ham']['legitimate']} of {total('ham')}", f"{by['spam']['legitimate']} of {total('spam')}",
                             f"{by['smishing']['legitimate']} of {total('smishing')}"])
        lines += _table(["Set", "System", "Legitimate cleared", "Spam cleared", "Smishing cleared"], rows)
        rows = []
        for key, title in DEV_SETS:
            if key == "transfer_209":
                continue
            states = dev_v32["sets"][key]["state_by_label"]
            for label, name in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
                rows.append([title, name, states[label]["verified"], states[label]["elsewhere"], states[label]["not checked"]])
        lines += ["Where the check put each message (all messages, whatever the model read):", ""]
        lines += _table(["Set", "True label", "Verified", "Elsewhere", "Not checked"], rows)
        outside = dev_v32["sets"]["external"]
        pairs = dev_v32.get("pairs")
        if pairs:
            answers = pairs["answers"]
            lines += [f"**v3.2b.** The lists are too short: asked from the name alone, the model gives the main site and little else, so "
                      f"legitimate messages whose link uses the organisation's own short-link domain or country site land in "
                      f"\"elsewhere\". v3.2b (rule written down before any pair lookup) asks once about each organisation and each plain "
                      f"domain not on its list, showing the name and the domain and nothing else. {pairs['looked_up']} pairs were looked "
                      f"up (${pairs['cost_usd']:.2f}): {answers.get('yes', 0)} answered yes, {answers.get('no', 0)} no, "
                      f"{answers.get('unknown', 0)} unknown. Only a yes counts. With the pairs:", ""]
            rows = []
            for key, title in DEV_SETS:
                if key == "transfer_209":
                    continue
                states = dev_v32["sets"][key]["with_pairs"]["state_by_label"]
                for label, name in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
                    rows.append([title, name, states[label]["verified"], states[label]["elsewhere"], states[label]["not checked"]])
            lines += _table(["Set", "True label", "Verified", "Elsewhere", "Not checked"], rows)
            rows = []
            for key, title in DEV_SETS:
                if key == "transfer_209":
                    continue
                by = dev_v32["sets"][key]["with_pairs"]["pair_answers_by_label"]
                for label, name in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
                    rows.append([title, name, by[label].get("yes", 0), by[label].get("no", 0), by[label].get("unknown", 0)])
            lines += ["The control. The pair lookup is shown a domain taken from the message, so the links of the smishing messages test "
                      "whether a look-alike is ever answered yes. Pair answers, counted once per message and link domain:", ""]
            lines += _table(["Set", "True label of the message", "Yes", "No", "Unknown"], rows)
            outside = outside["with_pairs"]
        why = outside["not_checked_reasons_for_legitimate"]
        lines += ["Why the outside legitimate messages were not checked" + (" (with the pairs)" if pairs else "") + ": "
                  + "; ".join(f"{reason}, {n}" for reason, n in why.items()) + ".", ""]
        bands = ("0-5", "6-10", "11-20", "21+")
        rows = []
        for state, by in outside["read_as_legitimate_by_state_and_doubt"].items():
            for label, name in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
                rows.append([state.capitalize(), name, *(by[label][band] for band in bands)])
        lines += ["Outside messages the model read as legitimate, by the check's result" + (" (with the pairs)" if pairs else "")
                  + " and by the model's doubt:", ""]
        lines += _table(["Check", "True label", *(f"Doubt {band}%" for band in bands)], rows)
        matched = dev_v32["sets"]["test_283"]["matched_267"]
        rows = [[name, b["tp"], b["fp"], b["fn"], b["tn"], _f(b["precision"]), _f(b["recall"]), _f(b["specificity"]), _f(b["f1"])]
                for name, b in matched["systems"].items()]
        lines += ["The matched 267, spam counted as malicious, second look counted as flagged:", ""]
        lines += _table(["System", "Malicious flagged", "Legitimate flagged", "Malicious cleared", "Legitimate cleared", "Precision",
                         "Recall", "Specificity", "F1"], rows)
        lines += _table(["Pair", "Only the first right", "Only the second right", "Exact McNemar p"],
                        [[pair, row["only_ours_right"], row["only_theirs_right"], _p(row["p_value"])] for pair, row in matched["paired"].items()])
    if dev_prior:
        given = dev_prior["p1_messages_given_first_party_evidence"]
        lines += ["### 3. The earlier study's P0 and P1 on the outside messages, text only", "",
                  f"`py -m detector.dev.prior`. The earlier study's own prompt builders, model ({dev_prior['model']}), output schema and "
                  f"token limit, run the way the earlier project ran them on its transfer set: no link is opened, no brand search, "
                  f"and one line says so. P1's evidence is the earlier project's frozen snapshot of first-party pages, which matched "
                  f"{sum(given.values())} of the {dev_prior['messages']} messages. **These are not the systems scored on the 283**, "
                  f"which read link evidence, a brand search and, for P1, a live first-party search. "
                  + ("One more row is a control for the model: adopted P0's prompt, unchanged, sent to the detector's own model "
                     f"({dev_prior['arms']['adopted_p0_same_model']['model']}, same reasoning setting as the detector). "
                     if "adopted_p0_same_model" in dev_prior["arms"] else "")
                  + "Cleared means the answer \"legitimate\".", ""]
        rows = []
        for key, title in DEV_PRIOR_NAMES:
            block = dev_prior["systems"].get(key)
            if block:
                b, c = block["binary"], block["cleared_by_label"]
                rows.append([title, _cell(c["ham"]), _cell(c["spam"]), _cell(c["smishing"]), _f(b["precision"]), _f(b["recall"]),
                             _f(b["specificity"]), _f(b["f1"])])
        lines += _table(["System", "Legitimate cleared", "Spam cleared", "Smishing cleared", "Precision", "Recall", "Specificity", "F1"], rows)
        lines += _table(["Pair", "Only the first right", "Only the second right", "Exact McNemar p"],
                        [[pair, row["only_ours_right"], row["only_theirs_right"], _p(row["p_value"])] for pair, row in dev_prior["paired"].items()])
        other = dev_prior.get("detector_at_other_bars")
        if other:
            arms_shown = [arm for arm in ("adopted_p0", "adopted_p0_same_model") if arm in dev_prior["systems"]]
            names = dict(DEV_PRIOR_NAMES)
            lines += ["Post hoc, like for like: the detector with other bars for the model's doubt, on the same messages. For each "
                      "earlier system the last columns give the messages only the detector got right, the messages only that system "
                      "got right, and the exact McNemar p:", ""]
            lines += _table(["Detector's bar", "Legitimate cleared", "Spam cleared", "Smishing cleared", "F1",
                             *(f"Against: {names[arm]}" for arm in arms_shown)],
                            [[f"{row['clear_below']}%", _cell(row["cleared_by_label"]["ham"]), _cell(row["cleared_by_label"]["spam"]),
                              _cell(row["cleared_by_label"]["smishing"]), _f(row["binary"]["f1"]),
                              *(f"{row['against'][arm]['only_ours_right']} / {row['against'][arm]['only_theirs_right']}, {_p_is(row['against'][arm]['p_value'])}"
                                for arm in arms_shown)] for row in other])
        rows = []
        for arm, block in dev_prior["arms"].items():
            for gold, name in (("ham", "legitimate"), ("spam", "spam"), ("smishing", "smishing")):
                three = (block.get("three_way_by_gold") or {}).get(gold)
                if three:
                    rows.append([dict(DEV_PRIOR_NAMES)[arm], name, three["legitimate"], three["spam"], three["phishing"], three["none"]])
        if rows:
            lines += ["What the two three-way systems answered:", ""]
            lines += _table(["System", "True label", "Legitimate", "Spam", "Phishing", "No answer"], rows)
    if DEV_FINDINGS.exists():  # written by hand
        lines += [DEV_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


OUTSIDE2_GROUPS = (("legit/hf_full", "New legitimate, India (named sender)"), ("smishing/ncsu", "Smishing, gateways (families not drawn before)"),
                   ("spam/revised_indian", "Spam, India (families not drawn before)"))
OUTSIDE2_SYSTEMS = (("v3.1", "v3.1"), ("v3.2b, verified under 21% doubt", "v3.2b, verified under 21% doubt (under test)"),
                    ("v3.2b", "v3.2b"), ("v3.2", "v3.2"), ("judgement alone", "Judgement alone, no bar"))
SENDER_STATES = ("verified", "elsewhere", "not checked")


def _outside2_section(out: dict, manifest: dict | None) -> list[str]:
    """v3.2b on messages it had not seen: plan fixed before the file was downloaded, one paid pass."""

    run = out.get("run") or {}
    strata = (manifest or {}).get("strata", {})
    under_test = out["under_test"]
    lines = ["## Second outside test: v3.2b on messages it had not seen", "",
             f"The version from the development work (`{under_test}`) was scored against v3.1 on {out['messages']:,} messages "
             "neither had been run on. The legitimate messages come from the full Hugging Face file behind the 10,000-row preview "
             "used in the first outside test: real messages from a named sender ID that the file's author did not flag as phishing. "
             "The smishing and the spam come from the first outside test's own files, from template families that test did not "
             "draw. Every message is in English, shows a readable link, is the only one drawn from its family, and shares no family "
             "with anything used before, the first outside test's other candidates included. The selection rules, the systems and "
             "the pass marks were committed in `outside2/PLAN.md` before the file was downloaded, and hashed in "
             "`outside2/FREEZE_OUTSIDE2.json` before the first call."
             + (f" One paid pass: {run['paid_calls']:,} calls, ${run['spend_usd']:.2f} of the ${run['approved_usd']:.2f} set as its "
                f"limit (total ${run['spend_total_usd']:.2f} of the ${run['cap_usd']:.0f} cap)." if run else ""), "",
             "**What this is and is not.** It is a held-out check of one change, the sender check, on the kind of message the "
             "change was built for. The legitimate messages come from the same collection as 35 of the first outside test's "
             "messages, so they are new messages and new templates but not a new kind of source. Their label is the file "
             "author's flag, set by a model, and was not reviewed here. The smishing and spam families are the ones left after "
             "the first test's draw, so they are the rarer, smaller families of the same files. No message link was opened.", ""]
    if strata:
        legit = strata.get("legit/hf_full", {})
        rule = legit.get("source_rule", {})
        if legit:
            lines += [f"How the legitimate messages were chosen (counts only; no message was read to choose it). Of {legit['rows']:,} rows: "
                      f"{rule.get('flagged_phishing', 0):,} flagged as phishing, {rule.get('generated', 0):,} generated, "
                      f"{rule.get('no_named_sender', 0):,} without a named sender; {legit['by_source_rule']:,} pass the source rule; "
                      f"{legit['in_english']:,} in English; {legit['with_readable_link']:,} with a readable link; "
                      f"{legit['distinct_texts']:,} distinct texts; {legit['eligible_messages']:,} left after the overlap screen, in "
                      f"{legit['eligible_families']:,} families; {legit['sampled']:,} drawn, one per family.", ""]
        carried = [(title, strata[key]) for key, title in OUTSIDE2_GROUPS[1:] if key in strata]
        if carried:
            lines += ["The smishing and spam: " + "; ".join(
                f"{title.split(',')[0].lower()}, {block['carried_from_undrawn_families']:,} messages in families the first test did not draw, "
                f"{block['eligible_messages']:,} after the stricter screen, in {block['eligible_families']:,} families, {block['sampled']:,} drawn"
                for title, block in carried) + ".", ""]
    if not out.get("complete", True):
        missing, looked = out["without_a_usable_answer"], out.get("lookups") or {}
        lines += [f"**The run is incomplete.** Without a usable answer: facts {missing['facts']}, judgement {missing['judgement']}, "
                  f"organisation lookups {looked.get('lookups_without_an_answer', 0)}, pair lookups "
                  f"{looked.get('pairs_without_an_answer', 0)}.", ""]
    headline = out.get("more_cleared_at_no_cost_in_safety")
    lines += [f"**Pass marks met: {out['claims_met']} of {out['claims_total']}.** The headline claim (more legitimate messages cleared "
              f"at no cost in safety) needs {', '.join(out['headline_marks'])} together: "
              + ("not decidable" if headline is None else ("**met**" if headline else "**not met**")) + ".", ""]
    lines += _table(["", "Claim", "Pass mark", "Observed", "Met"],
                    [[c["id"], c["name"], c["pass_mark"],
                      "n/a" if c["observed"] is None else (_p(c["observed"]) if c["id"] == "F1" else _f(c["observed"])),
                      "n/a" if c["met"] is None else ("yes" if c["met"] else "**no**")] for c in out["claims"]])
    lines += ["Where each group ends up (count, share and Wilson 95% interval for \"cleared\"):", ""]
    rows = []
    for key, title in OUTSIDE2_GROUPS:
        block = out["by_stratum"].get(key)
        for system, name in OUTSIDE2_SYSTEMS if block else ():
            m = block["systems"][system]
            rows.append([title, block["rows"], name, _count_ci(m["cleared"]), m["second_look"]["rows"], m["labelled_spam"]["rows"],
                         m["labelled_smishing"]["rows"]])
    lines += _table(["Group", "Messages", "System", "Cleared", "Second look", "Labelled spam", "Labelled smishing"], rows)
    lines += ["Each version against v3.1 on the same messages. \"Right\" means cleared for a legitimate message and not cleared for "
              "a malicious one (exact McNemar):", ""]
    lines += _table(["Group", "Version", "Messages", "Only this version right", "Only v3.1 right", "p"],
                    [[title, name, row["rows"], row["only_this_right"], row["only_v3.1_right"], _p(row["p_value"])]
                     for key, title in OUTSIDE2_GROUPS for system, name in OUTSIDE2_SYSTEMS[1:4]
                     for row in [out["against_v3.1"].get(key, {}).get(system)] if row])
    lines += ["As a two-way sorter (flagged means not cleared; malicious means smishing or spam). The mix of groups was chosen, "
              "not observed, so precision here says nothing about a real inbox:", ""]
    lines += _table(["System", "Malicious flagged (recall)", "Legitimate cleared (specificity)", "Precision", "F1", "Malicious cleared"],
                    [[name, _f(b["recall"]), _f(b["specificity"]), _f(b["precision"]), _f(b["f1"]), b["fn"]]
                     for system, name in OUTSIDE2_SYSTEMS for b in [out["binary"].get(system)] if b])
    check = out["sender_check"]
    lines += ["What the sender check found (with the pair lookups), by group:", ""]
    lines += _table(["Group", "Messages", *(state.capitalize() for state in SENDER_STATES), "Verified only through a pair lookup",
                     "Verified and cleared", "Cleared by v3.1, held because the link is elsewhere"],
                    [[title, out["by_stratum"][key]["rows"], *(check["state_by_stratum"][key].get(state, 0) for state in SENDER_STATES),
                      check["verified_by_a_pair"][key], check["verified_and_cleared"][key], check["held_because_elsewhere"][key]]
                     for key, title in OUTSIDE2_GROUPS if key in out["by_stratum"]])
    reasons = check.get("not_checked_reasons_for_legitimate") or {}
    if reasons:
        lines += ["- **Why legitimate messages were not checked.** " + "; ".join(f"{reason}: {n}" for reason, n in
                                                                                sorted(reasons.items(), key=lambda item: -item[1])) + "."]
    bands = ("0-5", "6-10", "11-20", "21+")
    for key, title in OUTSIDE2_GROUPS:
        doubt = out["doubt_of_messages_read_as_legitimate"].get(key)
        if doubt and any(n for by_band in doubt.values() for n in by_band.values()):
            lines += [f"- **The model's doubt on the messages it read as legitimate: {title.split(',')[0].lower()}** (by what the sender "
                      "check found; doubt in percent: messages). "
                      + "; ".join(f"{state}: " + ", ".join(f"{band}: {doubt[state].get(band, 0)}" for band in bands)
                                  for state in SENDER_STATES if state in doubt) + "."]
    looked = out.get("lookups") or {}
    if looked:
        answers = ", ".join(f"{answer}: {n}" for answer, n in sorted(looked.get("pair_answers", {}).items())) or "none"
        cost = sum(value or 0 for value in looked.get("cost_usd", {}).values())
        lines += [f"- **Lookups.** {looked['organisation_names']:,} organisation names: {looked['from_the_frozen_registry']:,} already in "
                  f"the frozen registry, {looked['looked_up']:,} looked up ({looked['with_a_list']:,} have a list of domains). "
                  f"{looked['pairs_looked_up']:,} organisation and domain pairs asked ({answers}). Lookups cost ${cost:.2f}; "
                  f"without an answer: {looked['lookups_without_an_answer']} names, {looked['pairs_without_an_answer']} pairs."]
    stability = out["stability"]
    if stability.get("both_answered"):
        changes = ", ".join(f"{pair}: {n}" for pair, n in stability["changes"].items()) or "none"
        lines += [f"- **Asked twice.** Of {stability['both_answered']} messages whose judgement was requested a second time, the label "
                  f"was the same for {_count_ci(stability['same_reading'])}; the outcome was the same for "
                  f"{_count_ci(stability['same_outcome'][under_test])} under the version under test and "
                  f"{_count_ci(stability['same_outcome']['v3.1'])} under v3.1. Changes under the version under test: {changes}."]
    lines += [f"- **Answers.** Messages without a usable answer: facts {out['without_a_usable_answer']['facts']}, judgement "
              f"{out['without_a_usable_answer']['judgement']}.", ""]
    if OUTSIDE2_FINDINGS.exists():
        lines += [OUTSIDE2_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


def _results_sections(results: dict) -> list[str]:
    lines: list[str] = []
    titles = {"test_283": "The 283 (development set, contaminated)", "transfer_209": "Transfer 209 (clean test)"}
    for name, block in results["sets"].items():
        lines += [f"### {titles.get(name, name)}", "", f"Gold labels: {block['gold_counts']}.", ""]
        masks = [("all", "all messages")]
        if "matched_267" in block["systems"]["detector"]:
            masks.insert(0, ("matched_267", "matched 267"))
        for mask, label in masks:
            lines += [f"**Binary view (spam counted as malicious), {label}.** Intervals are 95% bootstrap.", ""]
            lines += _systems_table(block, "binary", mask)
        lines += ["**Threat view (smishing against everything else), all messages.**", ""]
        lines += _systems_table(block, "threat", "all")
        for mask, label in masks:
            lines += [f"**Paired comparisons, binary view, {label}.**", ""]
            lines += _paired_table(block, mask)
        strata = [m for m in block["systems"]["detector"] if m.startswith("stratum_") or m.startswith("source_")]
        if strata:
            rows = []
            for mask in strata:
                for key, system_name in SYSTEM_NAMES[:1] + SYSTEM_NAMES[3:4] + SYSTEM_NAMES[6:7] + SYSTEM_NAMES[8:9]:
                    system = block["systems"].get(key, {}).get(mask)
                    if system:
                        m = system["binary"]
                        rows.append([mask.replace("stratum_", "").replace("source_", "source: "), system_name, m["n"],
                                     f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}", _f(m["recall"]), _f(m["specificity"])])
            lines += ["**By stratum, binary view.**", ""]
            lines += _table(["Stratum", "System", "n", "TP/FP/FN/TN", "Recall", "Specificity"], rows)
        per_class = block["systems"]["detector"]["all"].get("per_class")
        if per_class:
            lines += ["**Detector, three-way.** Rows are gold labels, columns are predictions.", ""]
            labels = ("ham", "spam", "smishing")
            lines += _table(["Gold", *labels, "Recall", "Precision"],
                            [[g, *(per_class["confusion"][g][p] for p in labels), _f(per_class[g]["recall"]),
                              _f(per_class[g]["precision"])] for g in labels])
        verdict = block["staff_verdict"]
        lines += ["**Staff verdict.**", ""]
        lines += _table(["Verdict", "Messages", "Gold labels"],
                        [[v, d["n"], d["gold"]] for v, d in verdict["by_verdict"].items()])
        ci = verdict["abstention_ci95"]
        lines += [f"Abstention rate (\"can't verify\"): {_f(verdict['abstention_rate'])} [{_f(ci[0])}, {_f(ci[1])}]. "
                  f"Rules fired, by gold label: {verdict['rules_fired_by_gold']}.", ""]
        g = block["grounding"]
        lines += ["**Grounding.** "
                  f"{g['grounded_factual_statements']} of {g['factual_statements']} factual statements in the explanations can be "
                  f"re-checked against the message or the registry (rate {_f(g['grounding_rate'])}); "
                  f"{g['explanations_fully_grounded']} of {g['explanations']} explanations have no unsupported statement. "
                  f"The model offered {g['model_quotes_offered']} quotes; {g['model_quotes_dropped_as_non_literal']} were not "
                  f"literal and were dropped (literal rate {_f(g['model_quote_literal_rate'])}). "
                  f"Messages without model facts: {g['messages_without_model_facts']}; without a judgement: {g['messages_without_judgement']}.", ""]
        cost = block["cost_and_latency"]
        lines += ["**Cost and latency per call.**", ""]
        lines += _table(["Stage", "Calls", "Mean cost (USD)", "Median latency (s)", "95th percentile (s)", "Errors"],
                        [[stage, c["calls"], _f(c["mean_cost_usd"], 5), c["latency_median_s"], c["latency_p95_s"], c["errors"]]
                         for stage, c in cost.items()])
        if "ncsu_sensitivity" in block:
            s = block["ncsu_sensitivity"]
            rows = []
            for variant in ("excluded", "relabelled_malicious"):
                for key, system_name in SYSTEM_NAMES:
                    m = s[variant].get(key)
                    if m:
                        rows.append([variant.replace("_", " "), system_name, f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}",
                                     _f(m["recall"]), _f(m["specificity"]), _f(m["balanced_accuracy"])])
            lines += [f"**NCSU sensitivity.** {s['n_affected']} legitimate messages of this set also appear in the NCSU release.", ""]
            lines += _table(["Treatment", "System", "TP/FP/FN/TN", "Recall", "Specificity", "Balanced accuracy"], rows)
    return lines


def _combiner_section(combiner: dict) -> list[str]:
    lines: list[str] = []
    full = combiner["variants"]["full"]
    lines += [f"Combiner fitted on {combiner['subset_rows']:,} rows with answers from `{combiner['model']['model']}`. "
              f"Rows without model facts: {combiner['rows_without_model_facts']}; without a judgement: {combiner['rows_without_judgement']}. "
              f"Model quotes offered: {combiner['quotes']['offered']:,}; dropped as non-literal: {combiner['quotes']['dropped_non_literal']:,}.", ""]
    rows = []
    for name, variant in combiner["variants"].items():
        for t in variant["thresholds"]:
            oof = variant["training_oof"][str(t["specificity_target"])]
            rows.append([name, t["specificity_target"], _f(t["t_smishing"], 4), _f(t["t_spam"], 4), _f(oof["smishing_recall"]),
                         _f(oof["ham_kept_as_ham"]), _f(oof["spam_called_spam"]), _f(oof["malicious_recall_binary_view"])])
    lines += _table(["Combiner", "Specificity target", "t_smishing", "t_spam", "Smishing recall", "Ham kept as ham",
                     "Spam called spam", "Malicious recall (binary view)"], rows)
    lines += ["Largest standardised coefficients for the smishing class in the full combiner: "
              + ", ".join(f"`{name}` {value:+.2f}" for name, value in full["largest_smishing_coefficients"]) + ".", ""]
    lines += ["Rules on the training subset (firings by true label):", ""]
    lines += _table(["Rule", "Fired", "By label"],
                    [[rule, block["fired"], block["by_label"]] for rule, block in combiner["rules_on_training_subset"].items()])
    by_link = combiner.get("training_oof_by_link") or {}
    if by_link:
        lines += ["Full combiner at the primary thresholds, out of fold, by whether the message has a readable link "
                  "(weighted shares; the count is the number of subset rows):", ""]
        lines += _table(["True label", "Readable link", "Rows", "Called ham", "Called spam", "Called smishing"],
                        [[name.split("_", 1)[0], "yes" if "_with_" in name else "no", block["n"],
                          *(_f(block.get(f"called_{label}")) for label in ("ham", "spam", "smishing"))]
                         for name, block in by_link.items()])
    alone = combiner.get("judgement_alone_on_subset") or {}
    if alone.get("available"):
        lines += [f"The model's own label on the training subset, weighted: smishing recall {_f(alone['smishing_recall'])}, "
                  f"ham kept as ham {_f(alone['ham_kept_as_ham'])}, spam called spam {_f(alone['spam_called_spam'])}.", ""]
    return lines


LIVE_OUTCOMES = (("resolved", "Points to another site"), ("dead", "Dead"), ("not a redirect", "A page of the shortener itself"),
                 ("unreadable", "An address programs could read in different ways; nothing concluded"),
                 ("refused", "Refused (unusual port, or not a public address)"), ("too many hops", "Too long a chain of shorteners"),
                 ("error", "Could not be asked (a network fault)"), ("not asked", "Not asked"))


def _live_section(live: dict) -> list[str]:
    """Development after the second outside test: short links followed, and a public source for an organisation's websites."""

    links, systems = live["short_links"], live["systems"]
    short = ["v3.1", "v3.2b", "v3.3", "v3.3W", "v3.3U"][:len(systems)]
    public = len(systems) > 3
    lines = ["## After the second outside test: live checks (development)", "",
             "v3.2b cannot check a message whose link is a public short link, because the link does not show where it goes. v3.3 asks "
             "the shortening service where the link points and then treats that destination as if it had been written in the message "
             "(`live/resolve.py`, `live/check.py`). A host is contacted only if it, or the registered domain it belongs to, is on the "
             "detector's list of public shorteners, and only for the status and the address pointed to. The site a link leads to is "
             "never contacted, and an ordinary link is never opened. An address that a browser could read differently from the check "
             "is not used. "
             "Everything in this section is a development figure: v3.3 was built while looking at these messages.", "",
             f"The {links['different_links']} different short links in the three sets, asked between {links['asked_between_utc'][0]} and "
             f"{links['asked_between_utc'][1]}:", ""]
    lines += _table(["What the shortener answered", "Links"],
                    [[title, links["outcomes"].get(key, 0)] for key, title in LIVE_OUTCOMES if links["outcomes"].get(key, 0)])
    lines += ["Cleared messages by system, and how many messages the sender check called \"verified\" before and after the short links "
              "were followed" + (" (and from Wikidata's lists alone)" if public else "") + ":", ""]
    rows = []
    for name, groups in live["sets"].items():
        for group, block in groups.items():
            verified = [block["state_v3.2b"]["verified"], block["state_v3.3"]["verified"]]
            if public:
                verified.append(block["state_v3.3W"]["verified"])
            rows.append([name, group, "legitimate" if block["label"] == "ham" else block["label"], block["messages"],
                         block["with_a_short_link_to_follow"],
                         *(block["cleared"][system] for system in systems), " / ".join(str(v) for v in verified)])
    lines += _table(["Set", "Group", "Label", "Messages", "With a short link", *(f"Cleared by {name}" for name in short), "Verified"], rows)
    if public:
        lists = live["organisation_lists"]
        lines += [f"v3.3W uses no model memory for who operates a domain: an organisation's list is the frozen registry's or the official "
                  f"websites that Wikidata holds for an item of exactly that name, and no pair lookup counts. Of the {lists['names']} "
                  f"organisation names in the three sets, Wikidata has an item for {lists['wikidata_item_found']}, and "
                  f"{lists['wikidata_or_registry_list']} get a list that way; the model's memory gives {lists['model_or_registry_list']} "
                  "a list. v3.3U is v3.3 with Wikidata's websites added to each list.", ""]
    if DEV_LIVE_FINDINGS.exists():
        lines += [DEV_LIVE_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


def _outside3_prepared(manifest: dict, labelling: dict | None) -> list[str]:
    """The third outside test before it has run: what is fixed and what it waits for."""

    strata = manifest["strata"]
    new = sum(block["sampled"] for group, block in strata.items() if group.startswith("new/"))
    lines = ["## Third outside test: prepared, waiting for a person's labels", "",
             f"v3.3 will be scored against v3.1 on {manifest['messages']} messages nothing has been run on: {new} messages from the full "
             f"Hugging Face file whose label will be a person's, and {strata['smishing/ncsu']['sampled']} gateway smishing messages, one "
             "from every template family that neither earlier outside test drew. The systems, nine pass marks and the rule that turns "
             "the person's sheet into one label per message are fixed in `outside3/PLAN.md`. The paid pass refuses to start before the "
             "labels are stored, so no output of the detector on these messages exists when the labels are given."]
    if OUTSIDE3_FREEZE.exists():
        lines[-1] += (f" The plan, the code, the messages and the sheet's key were frozen on "
                      f"{_load(OUTSIDE3_FREEZE)['frozen_at_utc'][:10]} (`outside3/FREEZE_OUTSIDE3.json`), after two independent reviews of "
                      "the code; what they found and what was changed is deviation 36.")
    if labelling:
        lines[-1] += (f" The sheet holds {labelling['messages']} messages on {labelling['sheet_rows']} rows: the {new} new ones, the "
                      f"{labelling['review']['review/second_test_legit']} legitimate messages of the second outside test (so that test can "
                      f"be scored again on a person's labels), and {labelling['shown_twice']} messages shown twice.")
    return lines + [""]


OUTSIDE3_GROUPS = (("person/legitimate", "Legitimate (a person's label)"), ("person/spam", "Spam (a person's label)"),
                   ("person/smishing", "Smishing (a person's label)"), ("person/not sure", "The person was not sure"),
                   ("smishing/ncsu", "Smishing, gateways (families no test had drawn)"))
OUTSIDE3_SYSTEMS = (("v3.1", "v3.1"), ("v3.2b", "v3.2b"), ("v3.3", "v3.3 (under test)"), ("judgement alone", "Judgement alone, no bar"))
OUTSIDE3_FLAGS = (("new/unflagged", "Not flagged as phishing"), ("new/flagged_named_sender", "Flagged, named sender ID"),
                  ("new/flagged_other_sender", "Flagged, other sender or none"))
OUTSIDE3_SHARES = {"G2": "points", "G3": "share", "G4": "points", "G5": "share", "G6": "points", "G7": "points", "G8": "share",
                   "G9": "share"}
PERSON_LABELS = ("legitimate", "spam", "smishing", "not sure")


def _observed(claim: dict) -> str:
    value = claim["observed"]
    if value is None:
        return "n/a"
    kind = OUTSIDE3_SHARES.get(claim["id"])
    if kind == "points":
        return f"{100 * value:+.1f} points"
    return f"{100 * value:.1f}%" if kind == "share" else f"p = {_p(value)}"


def _outside3_section(out: dict, manifest: dict | None, labelling: dict | None) -> list[str]:
    """v3.3 on messages nothing had been run on, with a person's labels: plan and code frozen first, one paid pass."""

    run, labels, sizes = out.get("run") or {}, out["labels"], out["group_sizes"]
    under_test, minimum = out["under_test"], out["smallest_group_a_share_is_decided_on"]
    new = sum(block["sampled"] for group, block in manifest["strata"].items() if group.startswith("new/")) if manifest else None
    lines = ["## Third outside test: short links followed, scored on a person's labels", "",
             f"{under_test} is v3.2b with a public short link followed through its shortener (the live check above). It was scored "
             f"against v3.1 on {out['messages']} messages nothing had been run on"
             + (f": {new} messages from the full Hugging Face file, labelled by a person, and "
                f"{manifest['strata']['smishing/ncsu']['sampled']} gateway smishing messages, one from every template family that "
                "neither earlier outside test drew" if manifest else "")
             + ". The plan, the nine pass marks, the code, the messages and the sheet's key were frozen before any label existed "
             "(`outside3/PLAN.md`, `outside3/FREEZE_OUTSIDE3.json`), and the paid pass could not start before the labels were stored."
             + (f" It ran on {run['started_utc'][:10]}." if run.get("started_utc") else ""), ""]
    counted = ", ".join(f"{name}: {labels['labels'].get(name, 0)}" for name in PERSON_LABELS)
    lines += [f"**The labels.** One person labelled {labels['messages']} messages on {labels['rows']} rows without seeing any flag, "
              f"group or output of the detector ({counted}; {labels['rows_left_empty']} rows left empty). Of the "
              f"{labels['shown_twice']} messages shown twice, {labels['same_label_both_times']} got the same label both times."
              + (f" The sheet also held the {labelling['review']['review/second_test_legit']} legitimate messages of the second "
                 "outside test, which are scored again further down." if labelling else ""), ""]
    flags = out.get("the_files_flag_by_the_persons_label") or {}
    if flags:
        lines += ["The file's own flag was set by a model. Against the person's label, on the new messages:", ""]
        lines += _table(["The file says", "Messages", *(name.capitalize() for name in PERSON_LABELS)],
                        [[title, sum(flags[key].values()), *(flags[key].get(f"person/{name}", 0) for name in PERSON_LABELS)]
                         for key, title in OUTSIDE3_FLAGS if key in flags])
    if not out.get("complete", True):
        missing, looked = out["without_a_usable_answer"], out.get("lookups") or {}
        lines += [f"**The run is incomplete.** Without a usable answer: facts {missing['facts']}, judgement {missing['judgement']}, "
                  f"organisation lookups {looked.get('lookups_without_an_answer', 0)}, pair lookups "
                  f"{looked.get('pairs_without_an_answer', 0)}; short links that could not be asked: "
                  f"{(looked.get('short_links') or {}).get('could_not_be_asked', 0)}.", ""]
    headline = out.get("more_cleared_at_no_cost_in_safety")
    undecided = out.get("safety_marks_not_decided") or []
    lines += [f"**Pass marks met: {out['claims_met']} of {out['claims_total']}; not decided: {out['claims_not_decided']}.** The headline "
              f"claim (more legitimate messages cleared at no cost in safety) needs {', '.join(out['gain_marks'])} met and none of "
              f"{', '.join(out['safety_marks'])} failed: "
              + ("not decidable" if headline is None else ("**met**" if headline else "**not met**")) + "."
              + (f" A mark on a share is not decided for a group smaller than {minimum} messages; that leaves "
                 f"{', '.join(undecided)} undecided here." if undecided else ""), ""]
    lines += _table(["", "Claim", "Pass mark", "Observed", "Met"],
                    [[c["id"], c["name"], c["pass_mark"], _observed(c),
                      "not decided" if c["met"] is None else ("yes" if c["met"] else "**no**")] for c in out["claims"]])
    lines += ["Where each group ends up (count, share and Wilson 95% interval for \"cleared\"):", ""]
    rows = []
    for key, title in OUTSIDE3_GROUPS:
        block = out["by_stratum"].get(key)
        for system, name in OUTSIDE3_SYSTEMS if block else ():
            m = block["systems"][system]
            rows.append([title, block["rows"], name, _count_ci(m["cleared"]), m["second_look"]["rows"], m["labelled_spam"]["rows"],
                         m["labelled_smishing"]["rows"]])
    lines += _table(["Group", "Messages", "System", "Cleared", "Second look", "Labelled spam", "Labelled smishing"], rows)
    lines += ["One version against another on the same messages. \"Right\" means cleared for a legitimate message and not cleared "
              "for a malicious one (exact McNemar):", ""]
    lines += _table(["Group", "Comparison", "Messages", "Only the first right", "Only the second right", "p"],
                    [[title, pair, row["rows"], row["only_the_first_right"], row["only_the_second_right"], _p(row["p_value"])]
                     for key, title in OUTSIDE3_GROUPS for pair, row in (out["paired"].get(key) or {}).items()])
    lines += ["As a two-way sorter of smishing against legitimate (flagged means not cleared; spam and \"not sure\" left out). The "
              "mix of groups was chosen, not observed, so precision here says nothing about a real inbox:", ""]
    lines += _table(["System", "Smishing flagged (recall)", "Legitimate cleared (specificity)", "Precision", "F1", "Smishing cleared"],
                    [[name, _f(b["recall"]), _f(b["specificity"]), _f(b["precision"]), _f(b["f1"]), b["fn"]]
                     for system, name in OUTSIDE3_SYSTEMS for b in [out["binary_smishing_against_legitimate"].get(system)] if b])
    check = out["sender_check"]
    states = lambda block: " / ".join(str(block.get(state, 0)) for state in SENDER_STATES)
    lines += ["What the sender check found, by group, before and after the short links were followed (verified / elsewhere / not "
              "checked):", ""]
    lines += _table(["Group", "Messages", "With a short link", "Before", "After", "Changed by following", "Verified and cleared",
                     "Cleared by v3.1, held because the link is elsewhere"],
                    [[title, out["by_stratum"][key]["rows"], check["messages_with_a_short_link_to_follow"][key],
                      states(check["state_without_following_links_by_stratum"][key]), states(check["state_by_stratum"][key]),
                      "; ".join(f"{change}: {n}" for change, n in check["state_changed_by_following_links"][key].items()) or "none",
                      check["verified_and_cleared"][key], check["held_because_elsewhere"][key]]
                     for key, title in OUTSIDE3_GROUPS if key in out["by_stratum"]])
    reasons = check.get("not_checked_reasons_for_legitimate") or {}
    if reasons:
        lines += ["- **Why legitimate messages were not checked.** " + "; ".join(f"{reason}: {n}" for reason, n in
                                                                                sorted(reasons.items(), key=lambda item: -item[1])) + "."]
    bands = ("0-5", "6-10", "11-20", "21+")
    for key, title in OUTSIDE3_GROUPS:
        doubt = out["doubt_of_messages_read_as_legitimate"].get(key)
        if doubt and any(n for by_band in doubt.values() for n in by_band.values()):
            lines += [f"- **The model's doubt on the messages it read as legitimate: {title.lower()}** (by what the sender check "
                      "found; doubt in percent: messages). "
                      + "; ".join(f"{state}: " + ", ".join(f"{band}: {doubt[state].get(band, 0)}" for band in bands)
                                  for state in SENDER_STATES if state in doubt) + "."]
    looked = out.get("lookups") or {}
    links = looked.get("short_links") or {}
    if links:
        asked = links.get("asked_between_utc") or [None, None]
        lines += [f"- **Short links.** {links['different_links']} different short links"
                  + (f", asked between {asked[0]} and {asked[1]}" if asked[0] else "") + ": "
                  + "; ".join(f"{title.lower()}: {links['outcomes'][key]}" for key, title in LIVE_OUTCOMES if links["outcomes"].get(key))
                  + f". Could not be asked: {links.get('could_not_be_asked', 0)}. Only the shorteners were contacted."]
    if looked:
        answers = ", ".join(f"{answer}: {n}" for answer, n in sorted(looked.get("pair_answers", {}).items())) or "none"
        cost = sum(value or 0 for value in looked.get("cost_usd", {}).values())
        lines += [f"- **Lookups.** {looked['organisation_names']:,} organisation names: {looked['from_the_frozen_registry']:,} already in "
                  f"the frozen registry, {looked['looked_up']:,} looked up ({looked['with_a_list']:,} have a list of domains). "
                  f"{looked['pairs_looked_up']:,} organisation and domain pairs asked ({answers}), "
                  f"{looked.get('pairs_from_short_links', 0)} of them because of where a short link pointed. Lookups cost ${cost:.2f}; "
                  f"without an answer: {looked['lookups_without_an_answer']} names, {looked['pairs_without_an_answer']} pairs."]
    stability = out["stability"]
    if stability.get("both_answered"):
        changes = ", ".join(f"{pair}: {n}" for pair, n in stability["changes"].items()) or "none"
        lines += [f"- **Asked twice.** Of {stability['both_answered']} messages whose judgement was requested a second time, the label "
                  f"was the same for {_count_ci(stability['same_reading'])}; the outcome was the same for "
                  f"{_count_ci(stability['same_outcome'][under_test])} under {under_test} and "
                  f"{_count_ci(stability['same_outcome']['v3.1'])} under v3.1. Changes under {under_test}: {changes}."]
    spent = sum((block.get("cost_usd") or 0) for block in (out.get("cost") or {}).values())
    lines += [f"- **Answers and cost.** Messages without a usable answer: facts {out['without_a_usable_answer']['facts']}, judgement "
              f"{out['without_a_usable_answer']['judgement']}. The detector's calls cost ${spent:.2f}"
              + (f"; the whole pass, with the lookups, ${run['spend_usd']:.2f} in {run['paid_calls']:,} paid calls (limit "
                 f"${run['approved_usd']:.2f})" if run.get("spend_usd") is not None else "") + ".", ""]
    again = out.get("second_outside_test_on_the_persons_labels")
    if again:
        by_label = again["cleared_by_label"]
        pair = again["v3.2b_against_v3.1_on_the_persons_legitimate"]
        lines += [f"**The second outside test's legitimate messages, on the person's labels.** That test called {again['messages']} "
                  "messages legitimate on a model's flag. The same person labelled them on the same sheet. v3.1 and v3.2b below are that "
                  "test's own outcomes; v3.3 is a development figure there, because it was designed while looking at those messages.", ""]
        lines += _table(["The person's label", "Messages", "Cleared by v3.1", "Cleared by v3.2b", "Cleared by v3.3 (development)"],
                        [[name.capitalize(), by_label[name]["rows"], by_label[name]["v3.1"], by_label[name]["v3.2b"], by_label[name]["v3.3"]]
                         for name in PERSON_LABELS if name in by_label and by_label[name]["rows"]])
        lines += [f"On the {pair['rows']} the person called legitimate, v3.2b cleared {pair['only_v3.2b_cleared']} that v3.1 did not and "
                  f"v3.1 cleared {pair['only_v3.1_cleared']} that v3.2b did not (exact McNemar p = {_p(pair['p_value'])}).", ""]
    if OUTSIDE3_FINDINGS.exists():
        lines += [OUTSIDE3_FINDINGS.read_text(encoding="utf-8").strip(), ""]
    return lines


def render() -> str:
    corpus, leak = _load(MANIFESTS / "corpus_manifest.json"), _load(MANIFESTS / "leakage_report.json")
    folds, subset = _load(MANIFESTS / "folds_manifest.json"), _load(MANIFESTS / "subset_manifest.json")
    combiner, results = _load(MANIFESTS / "combiner_manifest.json"), _load(RESULTS)
    freeze = _load(PACKAGE_ROOT / "FREEZE.json")
    llm_config = _load(PACKAGE_ROOT / "config" / "llm.json")
    base = {(m, v): _load(ARTIFACTS / "models" / m / v / "record.json") for m in ("tfidf", "transformer") for v in ("all", "core")}
    pool, funnel = corpus["counts"]["pool_all"], corpus["funnel"]

    lines = ["# Detector v2: build and evaluation report", ""]
    lines += ["## Status", ""]
    status = [
        ["Training pool, leakage proof", "done"],
        ["TF-IDF baseline (out-of-fold + final)", "done" if base[("tfidf", "all")] else "not run"],
        ["Transformer (out-of-fold + final), main pool", "done" if base[("transformer", "all")] else "not finished"],
        ["Transformer, pool without Munoz-Islam / IMC25", "done" if base[("transformer", "core")] else "not finished"],
        ["Model calls on the training subset", "done" if combiner else "waiting for a model key"],
        ["Combiner and thresholds", "done" if combiner else "waiting for the model calls"],
        ["Freeze", "written" if freeze else "not written"],
        ["Evaluation on the held-out sets", "done" if results else "not run"],
    ]
    lines += _table(["Step", "State"], status)
    if not results:
        lines += ["**No held-out result exists yet.** No prediction of this detector has been compared with a held-out label. "
                  "The sections on results below are filled in by `py -m detector.report` after the evaluation.", ""]
    else:
        lines += _headline(results)
        if FINDINGS.exists():  # written by hand after the evaluation; see the note at its top
            lines += [FINDINGS.read_text(encoding="utf-8").strip(), ""]
        v3 = _load(V3_RESULTS)
        if v3:
            lines += _v3_section(v3)
        investigation = _load(INVESTIGATION)
        if investigation:
            lines += _investigation_section(investigation)
        confirmation = _load(V31_RESULTS)
        if confirmation:
            lines += _v31_section(confirmation, _load(V31_BAR))
        external = _load(EXTERNAL_RESULTS)
        if external:
            lines += _external_section(external, _load(EXTERNAL_MANIFEST))
        dev = [_load(DEV_BARS), _load(DEV_V32), _load(DEV_PRIOR)]
        if any(dev):
            lines += _dev_section(*dev)
        outside2 = _load(OUTSIDE2_RESULTS)
        if outside2:
            lines += _outside2_section(outside2, _load(OUTSIDE2_MANIFEST))
        live = _load(DEV_LIVE)
        if live:
            lines += _live_section(live)
        outside3 = _load(OUTSIDE3_MANIFEST)
        outside3_results = _load(OUTSIDE3_RESULTS)
        if outside3_results:
            lines += _outside3_section(outside3_results, outside3, _load(OUTSIDE3_LABELLING))
        elif outside3:
            lines += _outside3_prepared(outside3, _load(OUTSIDE3_LABELLING))

    lines += ["## What was built", "",
              "A detector in which the language model reports facts and gives a judgement, and code decides.", "",
              "- **Deterministic facts** (`facts/`): links and their registered domains from the public suffix list, shorteners, "
              "IDN and look-alike checks against the registry, phone numbers, sender when the source recorded one, and one typed "
              "outcome per link (working, 5xx on a live host, 404, other 4xx, DNS-dead, no chain, not collected). No link is fetched; "
              "outcomes come from evidence frozen by the earlier study and exist only for the 283.",
              "- **Model facts** (`facts/llm_facts.py`): claimed organisation, requested actions, pressure, prize, relationship cues, "
              "bulk cues, opt-out. Each carries a quote, and code drops any item whose quote is not a literal substring of the message.",
              "- **Rules** (`rules.py`): official channel; policy contradiction; look-alike domain; credentials or payment sent elsewhere. "
              "Each cites the facts it used, and an unresolved fact never fires a rule.",
              "- **Text classifiers** (`models/`): TF-IDF + logistic regression and a fine-tuned xtremedistil-l6-h256, three classes, "
              "out-of-fold on folds grouped by template family.",
              "- **Model judgement** (`judgement.py`): a packet of the message, the evidence actually obtained and a collection-status "
              "block; three-way label with probabilities. Spam is its own label; nothing tells the model to file it under malicious.",
              "- **Combiner** (`combiner.py`): multinomial logistic regression over the classifiers' scores, the judgement, the model "
              "facts and a few source-robust deterministic features; thresholds set on training out-of-fold predictions.",
              "- **Outputs** (`outputs.py`): a classification that always answers; a staff verdict that comes from the rules only and "
              "is never \"safe\"; an explanation assembled in code from cited facts.", ""]
    if llm_config:
        lines += [f"Language model: `{llm_config['provider']}` / `{llm_config['model']}`, effort `{llm_config['effort']}`, "
                  f"spend cap ${llm_config['spend_cap_usd']:.0f}.", ""]

    lines += ["## Data and leakage accounting", "",
              f"{funnel['rows_loaded']:,} rows were read from seven sources and reduced to {funnel['exact_units']:,} distinct messages. "
              f"{funnel['excluded_leakage_units']:,} were removed because they match a held-out message exactly, by template or as a "
              f"near-duplicate (character 5-gram Jaccard at or above {leak['thresholds'].get('tau_exclude', 0.4)}), "
              f"{corpus['counts']['held_out_conflicts']['exact'] + corpus['counts']['held_out_conflicts']['template']} were held out for "
              f"conflicting labels, and template and near-duplicate deduplication left **{pool['total']:,}** training messages.", ""]
    lines += _table(["Pool", "Total", "ham", "spam", "smishing"],
                    [[name, block["total"], block["by_label"]["ham"], block["by_label"]["spam"], block["by_label"]["smishing"]]
                     for name, block in (("All sources", pool), ("Without IMC25", corpus["counts"]["pool_without_imc25"]),
                                         ("Without Munoz-Islam and IMC25", corpus["counts"]["pool_core_ablation_without_munoz_islam_and_imc25"]))])
    rows = [[name, block["anchor_messages"], block["exact_matches"], block["template_matches"],
             block["near_duplicate_matches_at_tau_exclude"], _f(block["max_similarity_to_any_anchor"], 4)]
            for name, block in leak["against"].items()]
    lines += ["Residual overlap between the final pool and each held-out set, re-checked independently by brute force:", ""]
    lines += _table(["Held-out set", "Messages", "Exact", "Template", "Near-duplicate", "Highest remaining similarity"], rows)
    ncsu = leak["held_out_messages_found_in_ncsu"]["test_283"]
    lines += [f"{sum(ncsu.values())} of the 283 also appear in the NCSU release ({ncsu}), and "
              f"{leak['test_283_with_a_copy_or_near_duplicate_elsewhere']} of the 283 have a copy or near-duplicate in some other public "
              "source. All of those copies were excluded from training. Details: `reports/phase1_corpus.md`.", ""]
    if folds:
        lines += [f"Folds: {folds['n_folds']}, stratified by label and grouped by template family; "
                  f"{folds['families_split_across_folds']} families are split across folds.", ""]

    lines += ["## Training-side results", "",
              "Everything in this section is measured on training data only, out-of-fold.", ""]
    rows = []
    for (model, variant), record in base.items():
        if record:
            recall = record.get("oof_recall_per_class") or {}
            rows.append([model, variant, record["n"], _f(record["oof_accuracy"], 4),
                         *(_f(recall.get(label), 4) if recall else "-" for label in ("ham", "spam", "smishing"))])
    lines += _table(["Model", "Pool", "Messages", "Out-of-fold accuracy", "ham recall", "spam recall", "smishing recall"], rows)
    if subset:
        lines += [f"Model calls run on a stratified subset of {subset['n']:,} training messages ({subset['by_label']}); "
                  "sample weights restore the pool's proportions.", ""]
        lines += _table(["Stratum", "In pool", "Sampled", "Weight"],
                        [[name, s["pool"], s["sampled"], s["weight"]] for name, s in subset["strata"].items()])
    if combiner:
        lines += _combiner_section(combiner)
    else:
        lines += ["The combiner has not been fitted: it needs the model's answers on the training subset.", ""]

    lines += ["## Results on the held-out sets", ""]
    if results:
        lines += [f"Model: `{results['model']['model']}`. Total model spend for the build and the evaluation: "
                  f"${results['spend_usd_total']:.2f}.", ""]
        if results.get("freeze_problems"):
            lines += ["**The evaluation ran although the freeze did not hold:** " + "; ".join(results["freeze_problems"]), ""]
        lines += _results_sections(results)
    else:
        lines += ["Not run. See the status table.", ""]

    lines += ["## Deviations", "",
              "Every departure from the brief and every look at held-out data is listed in `DEVIATIONS.md`. The ones that bear on "
              "how the results should be read:", "",
              "- Held-out texts (never labels) were read during the build for leakage exclusion, for mapping link evidence, and "
              "for an offline dry build of the held-out requests before the freeze.",
              "- The language model was changed twice before any paid call: Claude Opus 5.5 to Claude Sonnet 5.5, then, because "
              "the available account could call neither, to OpenAI `gpt-6.2-sol`. Every model-derived number in this report, "
              "including the plain-prompt baseline, comes from that one model.",
              "- Model calls ran on a stratified training subset of 2,648 messages, not the whole pool.",
              "- Training packets carry no link evidence; it exists only for the 283.",
              "- The freeze was written and committed before the evaluation, but at the user's instruction the evaluation ran "
              "without a separate human review of the freeze.", ""]

    lines += ["## Limits", "",
              "- **The 283 is a contaminated development set.** Earlier systems were tuned on it and this design follows lessons "
              "measured on it. A result on the 283 says how the detector does on messages its design has already seen described; "
              "it is not an estimate of performance on new messages.",
              "- **The transfer set confounds source with class.** Its legitimate half is one corpus without anonymisation tags and "
              "its malicious half is another with them. The tags are mapped to neutral tokens before any model sees them, and the "
              "ablation without IMC25 training data is the check on what remains, but the confound cannot be removed.",
              "- **Legitimate messages with links are rare in training.** Only 59 legitimate training messages carry a readable link, "
              "while every legitimate message in the 283 has one. Thresholds set at a specificity target on training data will not "
              "deliver that specificity on link-bearing legitimate messages.",
              "- **Link evidence exists only for the 283.** The combiner learned how much to trust the model's judgement from packets "
              "with no link evidence; the rules that need a link's end point can fire only on the 283.",
              "- **The registry is small.** 18 organisations with one reviewed domain each and three reviewed policies. The staff "
              "verdict can commit only on messages that name one of them, so a high abstention rate is expected and is by design.",
              "- **Spam is the thin class** (1,272 training messages, 404 outside IMC25), and the line between pushy marketing and "
              "smishing is where the classifiers are weakest.",
              "- **No sender information.** Only one training source records a sender and the registry has no reviewed sender IDs, "
              "so the sender check in the official-channel rule can only block the rule, never confirm it.",
              "- **The language model may have seen the held-out messages.** Both held-out sets are drawn from public "
              "collections. A model that scores well on them from the message alone may partly be recalling them, and nothing "
              "in this evaluation can separate that from skill.",
              "- **One model, one run.** Model answers are cached and replayed; run-to-run variation of the model was not measured.", ""]

    lines += ["## Reproducing", "", "See `README.md`. Hashes of the code, data manifests, model files, thresholds and the analysis plan "
              "are in `FREEZE.json`; `py -m detector.freeze verify` re-checks them.", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    print(f"written {OUT}")
