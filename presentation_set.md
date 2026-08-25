# Recommended presentation set

## Do not headline F1 or accuracy

F1 is the harmonic mean of precision and recall. Neither uses true negatives,
so on an 87%-positive cohort F1 is computed almost entirely from the class every
system already handles. Measured spread across the five systems, all 283 cases:

| metric | range | spread |
|---|---|---|
| F1 | 96.1 - 98.1 | **2.0** |
| recall | 96.8 - 99.2 | 2.4 |
| precision | 94.2 - 97.1 | 2.9 |
| accuracy | 92.9 - 96.6 | 3.7 |
| balanced accuracy | 76.9 - 89.3 | 12.4 |
| **specificity** | 55.9 - 79.4 | **23.5** |

F1 is the *least* discriminative metric available here. Specificity has 12x its
spread. Accuracy is worse still: always-malicious scores 87.3%.

## Present these instead

1. **Recall and specificity as a pair.** The intervention trades one for the
   other; collapsing them into a single number is what hid the result.
2. **Balanced accuracy** - (recall + specificity) / 2. The honest one-number
   summary when the classes are this unbalanced.
3. **MCC** - uses all four confusion cells, robust to base rate. Good as a
   single ranking column.
4. **The raw confusion matrix.** Four integers, no argument possible.
5. **Paired McNemar** for any claim that one system beats another.

## Primary estimate (conforming, n=205)

188 positive (smishing + spam), 17 negative (legitimate).

| system | n | TP | FP | FN | TN | recall | specificity | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|
| P0 | 205 | 180 | 0 | 8 | 17 | 95.7% | 100.0% | 97.9% | 0.807 |
| P1 | 195 | 176 | 2 | 2 | 15 | 98.9% | 88.2% | 93.6% | 0.871 |
| ablation | 195 | 176 | 1 | 2 | 16 | 98.9% | 94.1% | 96.5% | 0.906 |

## All cases (n=283)

249 positive (smishing + spam), 34 negative (legitimate).

| system | n | TP | FP | FN | TN | recall | specificity | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|
| P0 | 283 | 241 | 11 | 8 | 23 | 96.8% | 67.6% | 82.2% | 0.671 |
| P1 | 267 | 231 | 9 | 2 | 25 | 99.1% | 73.5% | 86.3% | 0.804 |
| ablation | 268 | 232 | 7 | 2 | 27 | 99.1% | 79.4% | 89.3% | 0.842 |

## One-sentence version for the abstract

> Across every configuration tested, recall on malicious messages stayed between
> 96.8% and 99.2%; the systems differed almost entirely in specificity, which
> ranged from 55.9% to 79.4%. Adding first-party and known-scheme evidence (P1)
> raised recall and lowered specificity without a significant net gain
> (McNemar p = 0.27); repairing how collection failures are presented to the model
> raised both (p = 0.006).

