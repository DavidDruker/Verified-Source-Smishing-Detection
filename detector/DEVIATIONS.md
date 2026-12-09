# Deviations and decisions log

Every departure from the build brief, and every look at held-out data, is recorded here as it happens.

| # | When (UTC) | What | Why | Effect on results |
|---|---|---|---|---|
| 1 | 2026-12-09 | Phase 1 read the gold labels of the 283 and the 209, and the *earlier* systems' predictions (frozen P0, adopted P0, adopted P1), to reproduce the published counts. | The brief requires this check before anything is built. No prediction of the new detector existed. | None. Logged in `artifacts/test_access_log.jsonl`. |
| 2 | 2026-12-09 | Leakage exclusion runs **before** template and near-duplicate deduplication, not after it as the brief lists the steps. | A discarded duplicate could otherwise hide a leak behind the representative that replaced it. | Stricter; removes more training data. |
| 3 | 2026-12-09 | NCSU messages that are copies or near-duplicates of a held-out message are treated as held-out too (one hop). | The brief says to use NCSU for leakage matching; this removes campaign-mates of test messages. | 20 further units excluded beyond the direct matches. |
| 4 | 2026-12-09 | The test-exclusion threshold (0.40) is stricter than the duplicate threshold (0.50). | "Strict test exclusion" was an approved choice; 0.40 is the left edge of the valley in the similarity histogram. | 809 units excluded that a 0.50 threshold would have kept. |
| 5 | 2026-12-09 | The pool is 14,692 messages, not the ~27k the brief expected. | The expectation matches exact-level deduplication only (26,557 distinct texts). The brief also requires template and near-duplicate removal, which takes out 8,783 more. | Smaller, less repetitive pool. Spam is the thin class (1,272). |
| 6 | 2026-12-09 | 78 IMC25 rows holding a list of several messages are skipped. | They are not single SMS messages. | None material. |
| 7 | 2026-12-09 | IMC25 anonymisation tags (`<DATE_TIME>`, `<URL>`, `<NAMED_ENTITY>`, ...) are mapped onto the same tokens as real values for matching and for the classifiers. | 81% of IMC25 English rows carry a tag and no legitimate source does: left alone, the tags are a shortcut to the label. The transfer set's malicious half is IMC25, so the shortcut would also inflate the "clean" test. | Removes the fingerprint from model inputs; residual risk is reported with the no-IMC25 ablation. |
| 8 | 2026-12-09 | Python was already installed (3.14.6 via the `py` launcher, with numpy, scipy, scikit-learn and CPU torch). | The brief believed it was not. | Nothing was installed for Phases 0-1. Tests use the standard-library `unittest`, so `pytest` is not required. |
| 9 | 2026-12-09 | Pushing to GitHub: the brief said never push; the user then instructed, in this session, to commit and push at the end of each important phase. | Direct user instruction supersedes the brief. | Branch `claude/detector-v2-f8c280` is pushed after each phase. No message text or dataset is ever committed. |
