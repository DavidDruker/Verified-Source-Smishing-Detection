# Analysis plan

Written before any held-out label or prediction of this detector was looked at. Its SHA-256 is recorded in `FREEZE.json`; `evaluate.py` refuses to run if this file has changed since the freeze.

## What is being evaluated

One frozen detector: the code, models, thresholds, registry and prompts whose hashes are in `FREEZE.json`, with the language model named in `config/llm.json`. It is evaluated once.

## Held-out sets

| Set | Size | Status |
|---|---|---|
| `test_283` | 283 (34 legitimate, 116 spam, 133 smishing) | **Development set, contaminated.** Earlier systems were tuned on it, the design lessons this detector follows were measured on it, and its message texts were read during this build (leakage exclusion, link-evidence mapping). Results on it are reported as development-set results. |
| `matched_267` | the 267 of the 283 that have an adopted-P0 and an adopted-P1 prediction | Same status. Used for every comparison with adopted P0. |
| `transfer_209` | 209 (100 legitimate from NUS, 37 spam and 72 smishing from IMC25) | Clean test: never used for any decision. Caveat: source and class are confounded (all legitimate messages come from one corpus, all malicious ones from another, and only the latter carry anonymisation tags). |

Link evidence exists only for `test_283`. On `transfer_209` every link is `not_collected`.

## Views

- **Binary view**: malicious (smishing or spam) against legitimate. This is the earlier paper's question and the only view in which spam counts as malicious. All comparisons with P0 use it.
- **Threat view**: smishing against everything else. This is the detector's own question.
- **Three-way**: ham, spam, smishing, with per-class recall and precision.

## Operating point

Thresholds come from out-of-fold predictions on the training subset, at a specificity target of **0.95** (primary). The same procedure at 0.90 and 0.98 gives two secondary operating points, frozen with the primary one and reported next to it. No threshold is chosen or changed using a held-out set.

## Primary comparison

Detector against **adopted P0**, binary view, on `matched_267`:

- balanced accuracy of each, with 95% percentile bootstrap intervals (10,000 resamples of messages, seed 20261209);
- the paired difference in balanced accuracy, recall and specificity with a bootstrap interval;
- exact two-sided McNemar test on paired correctness, alpha 0.05.

This is the only confirmatory test. Everything below is descriptive; no correction for multiple comparisons is applied and none of it is to be read as confirmatory.

## Secondary results

For each held-out set, each view and each system: recall, specificity, precision, balanced accuracy, accuracy, MCC, with bootstrap intervals; the three-way confusion table.

Systems:

1. the detector (primary operating point, and the two secondary ones);
2. comparators with existing predictions and no new calls: frozen P0, adopted P0, adopted P1 (`test_283` only);
3. baselines: TF-IDF + logistic regression; the fine-tuned transformer alone; the same language model with a single plain prompt and the message only; the language model's packet judgement alone;
4. ablations: no rules; no model features in the combiner; no model anywhere (`llm_free`); no transformer; no judgement feature; no Munoz-Islam and IMC25 training data.

Paired comparisons (McNemar, bootstrap difference) of the detector against adopted P0, frozen P0, the plain-prompt baseline, the TF-IDF baseline and each ablation.

Strata on `test_283`: conforming (the earlier study's `reachable_link` is true) and unreachable.

Staff verdict: how many messages get each verdict, the abstention rate ("can't verify") with a Wilson interval, the gold labels behind each verdict, and which rules fired on which gold labels.

Grounding: the share of factual statements in the explanations whose support can be re-checked against the message or the registry; the share of explanations with no unsupported statement; the share of model quotes that were literal (and so kept).

Cost and latency per check, from recorded usage.

## Sensitivity analysis

Legitimate messages of `test_283` that also appear in the NCSU release keep their labels in every main result. Two extra tables recompute the binary view (a) with those messages removed and (b) with them relabelled malicious.

## Missing answers

The detector always answers: when a model call fails or is refused, the model features are marked unavailable and the remaining features and rules decide. In the per-system tables, a baseline that returns no answer for a message is counted as not flagging it, and the number of such messages is reported. A paired comparison uses only the messages the other system answered, and reports that number; this is why every comparison with adopted P0 runs on the matched 267.

## What will not happen after the freeze

No change to code, prompts, rules, registry, thresholds or this plan. A repeat run of the evaluation is allowed (answers are cached, so it reproduces the same numbers) and is logged. Anything else is a deviation and is written up in `DEVIATIONS.md`.
