# Main research report: P0 vs P1

**Positive class = malicious = smishing + spam. Negative class = legitimate.**
A spam message classified malicious is a true positive.

Cohort: 283 cases, {'legitimate': 34, 'smishing': 133, 'spam': 116}.

Micro-accuracy is shown but should not lead: on this cohort *always-malicious*
scores about 87%, so accuracy alone barely separates any system. Balanced
accuracy and MCC are the honest summary numbers.

## Primary estimate - conforming cases

n=205 - 188 positive (malicious), 17 negative (legitimate). {'legitimate': 17, 'smishing': 87, 'spam': 101}

| system | n | TP | FP | FN | TN | precision | recall | specificity | F1 | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| P0 (SmishX baseline) | 205 | 180 | 0 | 8 | 17 | 100.0% | 95.7% | 100.0% | 97.8 | 97.9% | 0.807 |
| P1 | 195 | 176 | 2 | 2 | 15 | 98.9% | 98.9% | 88.2% | 98.9 | 93.6% | 0.871 |
| Ablation: P1 packet, no added evidence | 195 | 176 | 1 | 2 | 16 | 99.4% | 98.9% | 94.1% | 99.2 | 96.5% | 0.906 |

P1 and the ablation show a smaller n: that arm stopped on budget with some malicious cases unmeasured. **Compare the rates, not the raw counts.**

Recall split across the two positive classes:

| system | smishing caught | spam caught |
|---|---|---|
| P0 (SmishX baseline) | 86/87 (98.9%) | 94/101 (93.1%) |
| P1 | 80/80 (100.0%) | 96/98 (98.0%) |
| Ablation: P1 packet, no added evidence | 80/80 (100.0%) | 96/98 (98.0%) |

Paired comparisons (McNemar, exact, two-sided):

- **p0 vs old_p1** (n=205): 1 cases only p0 got right, 3 only old_p1 got right, net +2, p=0.625
- **p0 vs new_p1** (n=205): 3 cases only p0 got right, 7 only new_p1 got right, net +4, p=0.34375
- **p0 vs adopted_p0** (n=195): 1 cases only p0 got right, 6 only adopted_p0 got right, net +5, p=0.125
- **adopted_p0 vs adopted_p1** (n=195): 2 cases only adopted_p0 got right, 1 only adopted_p1 got right, net -1, p=1.0

## Unreachable attrition (reported separately, per protocol)

n=76 - 60 positive (malicious), 16 negative (legitimate). {'legitimate': 16, 'smishing': 45, 'spam': 15}

| system | n | TP | FP | FN | TN | precision | recall | specificity | F1 | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| P0 (SmishX baseline) | 76 | 60 | 10 | 0 | 6 | 85.7% | 100.0% | 37.5% | 92.3 | 68.8% | 0.567 |
| P1 | 71 | 55 | 6 | 0 | 10 | 90.2% | 100.0% | 62.5% | 94.8 | 81.2% | 0.751 |
| Ablation: P1 packet, no added evidence | 72 | 56 | 5 | 0 | 11 | 91.8% | 100.0% | 68.8% | 95.7 | 84.4% | 0.794 |

P1 and the ablation show a smaller n: that arm stopped on budget with some malicious cases unmeasured. **Compare the rates, not the raw counts.**

Recall split across the two positive classes:

| system | smishing caught | spam caught |
|---|---|---|
| P0 (SmishX baseline) | 45/45 (100.0%) | 15/15 (100.0%) |
| P1 | 40/40 (100.0%) | 15/15 (100.0%) |
| Ablation: P1 packet, no added evidence | 41/41 (100.0%) | 15/15 (100.0%) |

Paired comparisons (McNemar, exact, two-sided):



## Eligibility review

n=2 - 1 positive (malicious), 1 negative (legitimate). {'legitimate': 1, 'smishing': 1}

| system | n | TP | FP | FN | TN | precision | recall | specificity | F1 | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| P0 (SmishX baseline) | 2 | 1 | 1 | 0 | 0 | 50.0% | 100.0% | 0.0% | 66.7 | 50.0% | 0.0 |
| P1 | 1 | 0 | 1 | 0 | 0 | 0.0% | - | 0.0% | - | - | 0.0 |
| Ablation: P1 packet, no added evidence | 1 | 0 | 1 | 0 | 0 | 0.0% | - | 0.0% | - | - | 0.0 |

P1 and the ablation show a smaller n: that arm stopped on budget with some malicious cases unmeasured. **Compare the rates, not the raw counts.**

Recall split across the two positive classes:

| system | smishing caught | spam caught |
|---|---|---|
| P0 (SmishX baseline) | 1/1 (100.0%) | - |
| P1 | - | - |
| Ablation: P1 packet, no added evidence | - | - |

Paired comparisons (McNemar, exact, two-sided):



n=283 - 249 positive (malicious), 34 negative (legitimate). {'legitimate': 34, 'smishing': 133, 'spam': 116}

| system | n | TP | FP | FN | TN | precision | recall | specificity | F1 | balanced | MCC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| P0 (SmishX baseline) | 283 | 241 | 11 | 8 | 23 | 95.6% | 96.8% | 67.6% | 96.2 | 82.2% | 0.671 |
| P1 | 267 | 231 | 9 | 2 | 25 | 96.2% | 99.1% | 73.5% | 97.7 | 86.3% | 0.804 |
| Ablation: P1 packet, no added evidence | 268 | 232 | 7 | 2 | 27 | 97.1% | 99.1% | 79.4% | 98.1 | 89.3% | 0.842 |

P1 and the ablation show a smaller n: that arm stopped on budget with some malicious cases unmeasured. **Compare the rates, not the raw counts.**

Recall split across the two positive classes:

| system | smishing caught | spam caught |
|---|---|---|
| P0 (SmishX baseline) | 132/133 (99.2%) | 109/116 (94.0%) |
| P1 | 120/120 (100.0%) | 111/113 (98.2%) |
| Ablation: P1 packet, no added evidence | 121/121 (100.0%) | 111/113 (98.2%) |



