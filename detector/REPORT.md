# Detector v2: build and evaluation report

## Status

| Step | State |
| --- | --- |
| Training pool, leakage proof | done |
| TF-IDF baseline (out-of-fold + final) | done |
| Transformer (out-of-fold + final), main pool | not finished |
| Transformer, pool without Munoz-Islam / IMC25 | not finished |
| Model calls on the training subset | waiting for a model key |
| Combiner and thresholds | waiting for the model calls |
| Freeze | not written |
| Evaluation on the held-out sets | not run |

**No held-out result exists yet.** No prediction of this detector has been compared with a held-out label. The sections on results below are filled in by `py -m detector.report` after the evaluation.

## What was built

A detector in which the language model reports facts and gives a judgement, and code decides.

- **Deterministic facts** (`facts/`): links and their registered domains from the public suffix list, shorteners, IDN and look-alike checks against the registry, phone numbers, sender when the source recorded one, and one typed outcome per link (working, 5xx on a live host, 404, other 4xx, DNS-dead, no chain, not collected). No link is fetched; outcomes come from evidence frozen by the earlier study and exist only for the 283.
- **Model facts** (`facts/llm_facts.py`): claimed organisation, requested actions, pressure, prize, relationship cues, bulk cues, opt-out. Each carries a quote, and code drops any item whose quote is not a literal substring of the message.
- **Rules** (`rules.py`): official channel; policy contradiction; look-alike domain; credentials or payment sent elsewhere. Each cites the facts it used, and an unresolved fact never fires a rule.
- **Text classifiers** (`models/`): TF-IDF + logistic regression and a fine-tuned xtremedistil-l6-h256, three classes, out-of-fold on folds grouped by template family.
- **Model judgement** (`judgement.py`): a packet of the message, the evidence actually obtained and a collection-status block; three-way label with probabilities. Spam is its own label; nothing tells the model to file it under malicious.
- **Combiner** (`combiner.py`): multinomial logistic regression over the classifiers' scores, the judgement, the model facts and a few source-robust deterministic features; thresholds set on training out-of-fold predictions.
- **Outputs** (`outputs.py`): a classification that always answers; a staff verdict that comes from the rules only and is never "safe"; an explanation assembled in code from cited facts.

Language model: `anthropic` / `claude-sonnet-5-5`, effort `low`, spend cap $55.

## Data and leakage accounting

46,221 rows were read from seven sources and reduced to 26,557 distinct messages. 2,854 were removed because they match a held-out message exactly, by template or as a near-duplicate (character 5-gram Jaccard at or above 0.4), 228 were held out for conflicting labels, and template and near-duplicate deduplication left **14,692** training messages.

| Pool | Total | ham | spam | smishing |
| --- | --- | --- | --- | --- |
| All sources | 14692 | 4756 | 1272 | 8664 |
| Without IMC25 | 6178 | 4756 | 404 | 1018 |
| Without Munoz-Islam and IMC25 | 6038 | 4756 | 357 | 925 |

Residual overlap between the final pool and each held-out set, re-checked independently by brute force:

| Held-out set | Messages | Exact | Template | Near-duplicate | Highest remaining similarity |
| --- | --- | --- | --- | --- | --- |
| ncsu_neighbours | 866 | 0 | 0 | 0 | 0.3972 |
| test_283 | 283 | 0 | 0 | 0 | 0.3983 |
| transfer_209 | 209 | 0 | 0 | 0 | 0.3983 |

220 of the 283 also appear in the NCSU release ({'exact': 170, 'near': 2, 'template': 48}), and 267 of the 283 have a copy or near-duplicate in some other public source. All of those copies were excluded from training. Details: `reports/phase1_corpus.md`.

Folds: 5, stratified by label and grouped by template family; 0 families are split across folds.

## Training-side results

Everything in this section is measured on training data only, out-of-fold.

| Model | Pool | Messages | Out-of-fold accuracy | ham recall | spam recall | smishing recall |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf | all | 14692 | 0.8981 | 0.9596 | 0.5692 | 0.9126 |
| tfidf | core | 6038 | 0.9551 | 0.9851 | 0.7171 | 0.8930 |

Model calls run on a stratified subset of 2,648 training messages ({'ham': 944, 'smishing': 1000, 'spam': 704}); sample weights restore the pool's proportions.

| Stratum | In pool | Sampled | Weight |
| --- | --- | --- | --- |
| ham/hard | 144 | 144 | 1.0 |
| ham/other | 4612 | 800 | 5.765 |
| smishing/core | 1018 | 500 | 2.036 |
| smishing/imc25 | 7646 | 500 | 15.292 |
| spam/core | 404 | 404 | 1.0 |
| spam/imc25 | 868 | 300 | 2.8933 |

The combiner has not been fitted: it needs the model's answers on the training subset.

## Results on the held-out sets

Not run. See the status table.

## Deviations

Every departure from the brief and every look at held-out data is listed in `DEVIATIONS.md`. The ones that bear on how the results should be read: held-out texts (not labels) were read during the build for leakage exclusion and for mapping link evidence; the model was changed from Claude Opus 5.5 to Claude Sonnet 5.5 before any paid call; model calls ran on a training subset, not the whole pool.

## Limits

- **The 283 is a contaminated development set.** Earlier systems were tuned on it and this design follows lessons measured on it. A result on the 283 says how the detector does on messages its design has already seen described; it is not an estimate of performance on new messages.
- **The transfer set confounds source with class.** Its legitimate half is one corpus without anonymisation tags and its malicious half is another with them. The tags are mapped to neutral tokens before any model sees them, and the ablation without IMC25 training data is the check on what remains, but the confound cannot be removed.
- **Legitimate messages with links are rare in training.** Only 59 legitimate training messages carry a readable link, while every legitimate message in the 283 has one. Thresholds set at a specificity target on training data will not deliver that specificity on link-bearing legitimate messages.
- **Link evidence exists only for the 283.** The combiner learned how much to trust the model's judgement from packets with no link evidence; the rules that need a link's end point can fire only on the 283.
- **The registry is small.** 18 organisations with one reviewed domain each and three reviewed policies. The staff verdict can commit only on messages that name one of them, so a high abstention rate is expected and is by design.
- **Spam is the thin class** (1,272 training messages, 404 outside IMC25), and the line between pushy marketing and smishing is where the classifiers are weakest.
- **No sender information.** Only one training source records a sender and the registry has no reviewed sender IDs, so the sender check in the official-channel rule can only block the rule, never confirm it.
- **One model, one run.** Model answers are cached and replayed; run-to-run variation of the model was not measured.

## Reproducing

See `README.md`. Hashes of the code, data manifests, model files, thresholds and the analysis plan are in `FREEZE.json`; `py -m detector.freeze verify` re-checks them.
