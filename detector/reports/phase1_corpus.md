# Phase 1: training pool and leakage accounting

Generated from `manifests/corpus_manifest.json` (built 2026-12-09T21:19:18+00:00). Counts and hashes only; no message text is stored in git.

## Sources

| Source | Role | Rows read | ham | spam | smishing | Skipped | SHA-256 (first 12) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| hard_ham | train (core) | 145 | 145 | 0 | 0 | 0 | 7f0f00115666 |
| imc25 | train (extended) | 22078 | 0 | 1380 | 20619 | 79 | 1bbd1e9e82c3 |
| mendeley | train (core) | 5971 | 4844 | 489 | 638 | 0 | 649844f1c62a |
| munoz_islam | train (extended) | 10191 | 3397 | 3397 | 3397 | 0 | 68f464b4276d |
| ncsu | leakage_only | - | - | - | - | - | 099723d386d6 |
| smishtank | train (core) | 1062 | 0 | 0 | 1062 | 0 | 55dd9a19d48b |
| smishx | train (core) | 1200 | 622 | 319 | 259 | 0 | 8d65e373b174 |
| uci | train (core) | 5574 | 4827 | 747 | 0 | 0 | 7d039a24a608 |

IMC25 is read for English rows only; 78 rows that hold a list of several messages and 1 row without a scam type are skipped. UCI `spam` is a two-class label and is treated as *not ham*: it defers to a three-class source that calls the same text spam or smishing.

## Funnel

| Stage | Count |
| --- | --- |
| Rows loaded | 46,221 |
| Rows dropped: empty or unlabelled | 1 |
| Rows dropped: not a single message | 78 |
| Distinct messages (exact level) | 26,557 |
| Label conflicts found, same text | 106 |
| Label conflicts found, same template | 175 |
| Excluded as leakage (test, transfer, NCSU neighbours) | 2,854 |
| Candidates left | 23,475 |
| After template-level dedupe | 22,220 |
| After near-duplicate dedupe = final pool | 14,692 |

Held out as label conflicts after leakage takes precedence: 82 same-text and 146 same-template (228 in all). Counting UCI `spam` as a three-class label would instead give 357 same-text conflicts.

## Final pool

| Pool | Total | ham | spam | smishing |
| --- | --- | --- | --- | --- |
| All sources | 14,692 | 4,756 | 1,272 | 8,664 |
| Without IMC25 | 6,178 | 4,756 | 404 | 1,018 |
| Ablation: without Munoz-Islam and IMC25 | 6,038 | 4,756 | 357 | 925 |

Template families: 13,169 (12,315 singletons; largest 113, 0.8% of the pool). Every CV split groups by family.

## Thresholds

Character 5-gram Jaccard on the masked template, computed exactly (no MinHash sketch).

- `tau_dup = 0.5`: Antimode of the nearest-neighbour similarity histogram over all distinct templates (bins 0.40-0.50 are the floor between the unique-message mode near 0.15 and the near-duplicate mode near 0.90). At or above it two messages are treated as the same message and one is kept.
- `tau_family = 0.4`: Left edge of the valley floor, where the unique-message mode has decayed. Messages linked at or above it (single linkage) share a template family and are never split across CV folds.
- `tau_exclude = 0.4`: Equal to tau_family and deliberately stricter than tau_dup: a training message is dropped if it is in the same template family as any test or transfer message, not only if it is the same message.

Nearest-neighbour similarity of every distinct template (before any exclusion):

```
0.00-0.05     51 #
0.05-0.10   1355 ######################
0.10-0.15   2637 ###########################################
0.15-0.20   2264 #####################################
0.20-0.25   1643 ###########################
0.25-0.30   1207 ####################
0.30-0.35    816 #############
0.35-0.40    554 #########
0.40-0.45    557 #########
0.45-0.50    396 ######
0.50-0.55    558 #########
0.55-0.60    609 ##########
0.60-0.65    650 ###########
0.65-0.70    749 ############
0.70-0.75    914 ###############
0.75-0.80   1247 ####################
0.80-0.85   1795 #############################
0.85-0.90   2678 ############################################
0.90-0.95   3069 ##################################################
0.95-1.00   1056 #################
```

## Leakage report

| Held-out set | Messages | Exact | Template | Near (>= 0.4) | Highest similarity left | Units excluded |
| --- | --- | --- | --- | --- | --- | --- |
| ncsu_neighbours | 866 | 0 | 0 | 0 | 0.3972 | 480 (278 exact, 106 template, 96 near) |
| test_283 | 283 | 0 | 0 | 0 | 0.3983 | 829 (283 exact, 93 template, 453 near) |
| transfer_209 | 209 | 0 | 0 | 0 | 0.3983 | 2,008 (109 exact, 14 template, 1885 near) |

**Zero overlap at every level: True.** The check is an independent brute-force pass over the final pool, run after the pool is built. Exclusion runs before any duplicate is discarded, so a dropped duplicate cannot hide a leak behind its representative.

- `ncsu_neighbours` are the 866 NCSU messages (of 28,749 distinct) that are copies or near-duplicates of a held-out message. They are treated as held-out too, which removes campaign-mates of test messages from training.
- 220 of the 283 appear in NCSU (170 exact, 48 template, 2 near).
- 214 of the 283 have an exact copy outside SmishX (mendeley 16, munoz_islam 14, ncsu 170, smishtank 27, uci 13); 267 have a copy or near-duplicate somewhere. Matching by row number would not have found them.
- Earlier inventory cross-check: all 283 test and 209 transfer messages are in it, and 0 of them are in the pool. 5,292 other inventory texts are in the pool: they are earlier development material, not test items.

## Artefacts (gitignored)

| File | SHA-256 |
| --- | --- |
| `artifacts/corpus/dropped_duplicates.jsonl` | `60b33b2ca5fdf401446fad97a99196eab3f33a75529488e94a0023e5aa27c4fb` |
| `artifacts/corpus/excluded_leakage.jsonl` | `0886b545b41eafc6a378f999b64e3ac95d9edc95f78f92e55901f1232c1032ab` |
| `artifacts/corpus/held_out_conflicts.jsonl` | `652203d75b93e99e078fbb22d945b9be0c5e8bbc7612bf4df7758d54e9a57592` |
| `artifacts/corpus/held_out_in_ncsu.json` | `b05f35244a37055bd24889513b1faad14d8b3eefb308da63d8d9f6b3aea42823` |
| `artifacts/corpus/pool.jsonl` | `786883ea2b0d55295f29e7becdb44faaef9180deb6c9d624dcd688db3e2eda10` |
