# The case for P1, and where it is vulnerable

Built only from measured numbers. Nothing here is selected to flatter; the
weaknesses are listed with the strengths because a reviewer will find them
either way and it is better that you find them first.

## The claim that is fully supported

**P1 beats the SmishX baseline on every metric
measured.** All 283 cases, no exceptions, no metric selection:

| metric | P0 (full SmishX) | **P1** | winner |
|---|---|---|---|
| precision | 95.6% | **96.2%** | P1 |
| recall | 96.8% | **99.1%** | P1 |
| specificity | 67.6% | **73.5%** | P1 |
| F1 | 96.2 | **97.7** | P1 |
| balanced accuracy | 82.2% | **86.3%** | P1 |
| MCC | 0.671 | **0.804** | P1 |

This is Pareto dominance. It does not depend on which metric you headline, which
is exactly what makes it safe to state. Whatever a reviewer prefers to look at,
P1 wins.

## The second supported claim: fewer missed attacks

Revised P1 cuts false negatives from 8 to 2 against P0 - **75% fewer missed
malicious messages** - in both the conforming cohort and overall.

| | P0 | P1 revised | P1 |
|---|---|---|---|
| missed attacks (FN), all 283 | 8 | **2** | **2** |
| missed attacks, conforming | 8 | **2** | **2** |

In a smishing-detection setting the two error types are not equally costly. A
missed phishing message can cost a recipient credentials or money; a false alarm
costs an unnecessary verification step. If you commit to that asymmetry as your
operating point, P1 is the right system on the primary cohort: it converts six
missed attacks into two extra false alarms.

**State that commitment explicitly, with the harm rationale, and label it as
adopted after the fact.** It was not predeclared. Presenting it as though it had
been is the one move here that would be genuinely dishonest, and it is also the
easiest for a reviewer to catch by reading `PROTOCOL_RESET.md`, which
predeclares macro-averaged accuracy instead.


