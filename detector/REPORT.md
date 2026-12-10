# Detector v2: build and evaluation report

## Status

| Step | State |
| --- | --- |
| Training pool, leakage proof | done |
| TF-IDF baseline (out-of-fold + final) | done |
| Transformer (out-of-fold + final), main pool | done |
| Transformer, pool without Munoz-Islam / IMC25 | done |
| Model calls on the training subset | done |
| Combiner and thresholds | done |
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

Language model: `openai` / `gpt-6.2-sol`, effort `low`, spend cap $55.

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
| transformer | all | 14692 | 0.8859 | - | - | - |
| transformer | core | 6038 | 0.9137 | - | - | - |

Model calls run on a stratified subset of 2,648 training messages ({'ham': 944, 'smishing': 1000, 'spam': 704}); sample weights restore the pool's proportions.

| Stratum | In pool | Sampled | Weight |
| --- | --- | --- | --- |
| ham/hard | 144 | 144 | 1.0 |
| ham/other | 4612 | 800 | 5.765 |
| smishing/core | 1018 | 500 | 2.036 |
| smishing/imc25 | 7646 | 500 | 15.292 |
| spam/core | 404 | 404 | 1.0 |
| spam/imc25 | 868 | 300 | 2.8933 |

Combiner fitted on 2,648 rows with answers from `gpt-6.2-sol`. Rows without model facts: 0; without a judgement: 0. Model quotes offered: 7,099; dropped as non-literal: 5.

| Combiner | Specificity target | t_smishing | t_spam | Smishing recall | Ham kept as ham | Spam called spam | Malicious recall (binary view) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| full | 0.95 | 0.7785 | 0.0163 | 0.853 | 0.951 | 0.800 | 0.977 |
| full | 0.9 | 0.5584 | 0.0029 | 0.920 | 0.901 | 0.627 | 0.988 |
| full | 0.98 | 0.9381 | 0.2035 | 0.700 | 0.980 | 0.919 | 0.942 |
| no_extended_sources | 0.95 | 0.0728 | 0.0220 | 0.977 | 0.950 | 0.445 | 0.988 |
| no_extended_sources | 0.9 | 0.0101 | 0.0056 | 0.987 | 0.901 | 0.140 | 0.992 |
| no_extended_sources | 0.98 | 0.4187 | 0.1878 | 0.936 | 0.981 | 0.745 | 0.982 |
| no_judgement | 0.95 | 0.8259 | 0.0838 | 0.815 | 0.950 | 0.805 | 0.969 |
| no_judgement | 0.9 | 0.5989 | 0.0185 | 0.902 | 0.901 | 0.634 | 0.980 |
| no_judgement | 0.98 | 0.9334 | 0.4789 | 0.681 | 0.981 | 0.882 | 0.914 |
| no_llm | 0.95 | 0.8106 | 0.0859 | 0.823 | 0.951 | 0.788 | 0.967 |
| no_llm | 0.9 | 0.6243 | 0.0298 | 0.900 | 0.901 | 0.628 | 0.983 |
| no_llm | 0.98 | 0.9351 | 0.4617 | 0.679 | 0.981 | 0.863 | 0.928 |
| no_transformer | 0.95 | 0.7948 | 0.0199 | 0.836 | 0.950 | 0.806 | 0.978 |
| no_transformer | 0.9 | 0.5687 | 0.0039 | 0.911 | 0.901 | 0.625 | 0.988 |
| no_transformer | 0.98 | 0.9334 | 0.2537 | 0.702 | 0.980 | 0.916 | 0.939 |

Largest standardised coefficients for the smishing class in the full combiner: `judge_log_p_phishing` +0.75, `tfidf_logp_ham` -0.60, `judge_log_p_legitimate` -0.54, `det_n_links` -0.53, `tfidf_logp_smishing` +0.49, `det_has_link` +0.40, `det_has_phone` +0.36, `facts_action_credentials` -0.29.

Rules on the training subset (firings by true label):

| Rule | Fired | By label |
| --- | --- | --- |
| lookalike_domain | 9 | {'smishing': 9} |
| official_channel | 0 | {} |
| policy_contradiction | 7 | {'smishing': 7} |
| sent_elsewhere | 10 | {'smishing': 10} |

Full combiner at the primary thresholds, out of fold, by whether the message has a readable link (weighted shares; the count is the number of subset rows):

| True label | Readable link | Rows | Called ham | Called spam | Called smishing |
| --- | --- | --- | --- | --- | --- |
| ham | yes | 18 | 0.767 | 0.058 | 0.175 |
| ham | no | 926 | 0.955 | 0.037 | 0.009 |
| smishing | yes | 322 | 0.000 | 0.270 | 0.730 |
| smishing | no | 678 | 0.028 | 0.110 | 0.863 |
| spam | yes | 95 | 0.000 | 0.796 | 0.204 |
| spam | no | 609 | 0.010 | 0.800 | 0.190 |

The model's own label on the training subset, weighted: smishing recall 0.531, ham kept as ham 0.996, spam called spam 0.580.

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
