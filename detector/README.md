# detector: facts-first smishing detector (v2)

A rebuild of the detector from the paper in this repository. It keeps the study's methodology
(frozen shared inputs, ablation attribution, SHA-256 freeze files, paired McNemar and bootstrap,
stratification by link state, template-family grouping, grounding checks, safety boundaries) and
none of its implementation.

**Design in one line:** the LLM reports facts, code decides. Four high-precision rules plus a learned
combiner produce the verdict; spam is a separate axis and never enters the threat verdict.

## Layout

| Path | What |
|---|---|
| `textnorm.py` | Canonical ID, template masking, source-agnostic model view |
| `similarity.py` | Exact character 5-gram Jaccard over sparse incidence matrices |
| `sources.py` | One loader per training source; label mapping |
| `testsets.py` | The 283, the matched 267, the transfer 209; label access is logged |
| `corpus.py` | Pool builder: three-level dedupe, leakage exclusion, families, leakage proof |
| `manifests/` | Hashes and counts (no text) |
| `reports/` | Phase reports |
| `DEVIATIONS.md` | Every departure from the brief and every look at held-out data |
| `artifacts/` | **Gitignored.** All data, text, caches and model files |

## Running

```
copy detector\config\paths.example.json detector\config\paths.local.json   (then edit the two paths)
py -m unittest discover -s detector/tests -t .
py -m detector.corpus
py -m detector.report_corpus
```

No message text and no dataset is committed to git. Nothing in this package fetches a message URL.
