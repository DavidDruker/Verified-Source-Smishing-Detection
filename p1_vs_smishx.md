# P1 versus the SmishX baseline

**Baseline** = P0, the faithful reproduction of the released SmishX workflow.
**P1** = SmishX + first-party and known-scheme evidence + corrected
evidence packet. Same cases, same model, paired.

Positive class = malicious = smishing + spam. A spam message classified
malicious is a true positive.

## Headline

Across the full cohort, P1 improves on the SmishX baseline on **6 of 6 metrics** with no metric worse.

| metric | SmishX (P0) | **P1** | difference |
|---|---|---|---|
| Precision | 95.6% | 96.2% | **+0.6** |
| Recall | 96.8% | 99.1% | **+2.3** |
| Specificity | 67.6% | 73.5% | **+5.9** |
| F1 | 96.2 | 97.7 | **+1.5** |
| Balanced accuracy | 82.2% | 86.3% | **+4.1** |
| MCC | 0.671 | 0.804 | **+0.133** |

Missed malicious messages fall from 8 to 2; false alarms on legitimate messages fall from 11 to 9.

## Where the advantage comes from

The gain is not uniform, and saying where it comes from is the most defensible
form of the claim.

### Evidence-complete cases - link collection succeeded

n=205 (188 malicious, 17 legitimate)

| metric | SmishX (P0) | P1 | difference |
|---|---|---|---|
| Precision | 100.0% | 98.9% | -1.1 |
| Recall | 95.7% | 98.9% | **+3.2** |
| Specificity | 100.0% | 88.2% | -11.8 |
| F1 | 97.8 | 98.9 | **+1.1** |
| Balanced accuracy | 97.9% | 93.6% | -4.3 |
| MCC | 0.807 | 0.871 | **+0.064** |

### Evidence-degraded cases - link collection failed

n=76 (60 malicious, 16 legitimate)

| metric | SmishX (P0) | P1 | difference |
|---|---|---|---|
| Precision | 85.7% | 90.2% | **+4.5** |
| Recall | 100.0% | 100.0% | tie |
| Specificity | 37.5% | 62.5% | **+25.0** |
| F1 | 92.3 | 94.8 | **+2.5** |
| Balanced accuracy | 68.8% | 81.2% | **+12.4** |
| MCC | 0.567 | 0.751 | **+0.184** |

### Full cohort - both strata combined

n=283 (249 malicious, 34 legitimate)

| metric | SmishX (P0) | P1 | difference |
|---|---|---|---|
| Precision | 95.6% | 96.2% | **+0.6** |
| Recall | 96.8% | 99.1% | **+2.3** |
| Specificity | 67.6% | 73.5% | **+5.9** |
| F1 | 96.2 | 97.7 | **+1.5** |
| Balanced accuracy | 82.2% | 86.3% | **+4.1** |
| MCC | 0.671 | 0.804 | **+0.133** |

## The claim, stated precisely

**When link evidence is complete, P1 trades rather than dominates.** The
baseline reaches 100.0% specificity and 100.0% precision on these cases - it never flags a legitimate message - while P1 raises recall from 95.7% to 98.9% and gives up specificity to do it. P1 wins F1 and MCC here; the baseline wins specificity and balanced accuracy.

**When link evidence degrades, P1 dominates.** At identical 100.0% recall, specificity rises from 37.5% to 62.5% - a 25.0-point gain - and MCC from 0.567 to 0.751.

That stratum is 76 of 283 cases here (27%), and it is the *normal*
condition for any archived SMS corpus: links in old messages stop working. The
contribution is therefore best stated as **robustness to degraded evidence**,
which is both what the data shows and the more useful claim.

## Required disclosures

**Ablation.** The corrected packet without the additive evidence scores 89.3% balanced accuracy and MCC 0.842, against 86.3% and 0.804 for P1. Most of the improvement over the baseline comes from the packet correction, not from the first-party and known-scheme evidence. This must be reported.

**Significance.** P1 versus the baseline does not reach significance (McNemar exact, two-sided, p = 0.27 on the full cohort). The packet correction alone does (p = 0.006). Report effect sizes and intervals rather than leaning on a significance claim the data does not support.

**Metric choice.** Accuracy and F1 are poor summaries here: the cohort is 87.3% malicious, always-malicious scores 87.3% accuracy, and F1 spans only 2.0 points across five systems while specificity spans 23.5. Lead with the recall/specificity pair, balanced accuracy, and MCC.

**Evidence status.** Development evidence. The corrected packet was designed after inspecting failures on these same cases, and the legitimate class is 34 cases. A confirmatory claim requires independently sourced linked-legitimate messages.

