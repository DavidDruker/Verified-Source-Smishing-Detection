# detector: facts-first smishing detector (v2)

A rebuild of the detector from the paper in this repository. It keeps the study's methodology
(frozen shared inputs, ablation attribution, SHA-256 freeze files, paired McNemar and bootstrap,
stratification by link state, template-family grouping, grounding checks, safety boundaries) and
none of its implementation.

**Design in one line:** the language model reports facts and gives a judgement, code decides. Four
high-precision rules plus a learned combiner produce the result; spam is a separate axis and never
enters the threat verdict.

## What it returns for a message

1. **Classification**: ham, spam or smishing, with probabilities. It always answers.
2. **Staff verdict**: "contradicts official policy" (a contradiction rule fired), "matches official
   channels" (the official-channel rule fired) or "can't verify". Never "safe".
3. **Explanation**: statements assembled in code from stored facts, each carrying the quote, link,
   registry entry or policy that supports it.

## How a message flows through it

```
message
  |- facts/deterministic.py   links, registered domains, look-alikes, numbers, typed link outcome
  |- facts/llm_facts.py       claimed organisation, requested actions, pressure, prize, relationship
  |                           cues, bulk cues, opt-out; each with a quote; non-literal quotes dropped
  |- rules.py                 four rules; each cites its facts; an unresolved fact never fires one
  |- models/tfidf.py          TF-IDF + logistic regression            \
  |- models/transformer.py    fine-tuned xtremedistil-l6-h256          > features.py -> combiner.py
  |- judgement.py             model's three-way label + probabilities /
  `- outputs.py               classification, staff verdict, explanation
```

## Layout

| Path | What |
|---|---|
| `textnorm.py`, `similarity.py`, `sources.py`, `corpus.py` | Phase 1: training pool, three-level dedupe, leakage exclusion and proof |
| `testsets.py` | The 283, the matched 267, the transfer 209; every label read is logged |
| `folds.py`, `subset.py` | One fold assignment for every model; the stratified subset that gets model calls |
| `psl.py`, `facts/` | Public suffix list, deterministic facts, typed link outcomes, model facts with quote checking |
| `registry.py`, `data/registry/` | Organisations and reviewed policies (data), policy re-check |
| `rules.py` | The four rules and the staff verdict |
| `llm/` | Provider-agnostic adapter: response cache, hard spend cap, Claude and OpenAI providers, an offline stand-in |
| `judgement.py` | Evidence packet with a collection-status block; the plain-prompt baseline |
| `models/` | TF-IDF baseline and transformer, out-of-fold on the shared folds |
| `features.py`, `combiner.py`, `outputs.py` | Combiner input, the combiner and its thresholds, the three outputs |
| `pipeline.py` | Training-side commands |
| `freeze.py`, `ANALYSIS_PLAN.md`, `evaluate.py`, `stats.py` | Freeze file, pre-written plan, the one-time evaluation |
| `report.py`, `REPORT.md` | The report, rendered from manifests and results |
| `manifests/`, `reports/` | Hashes, counts and aggregate results. No message text |
| `v3/` | Development after the evaluation: a decision layer in which the judgement decides (`policy.py`), a single-message check with both model calls side by side (`check.py`), and a no-cost re-score on cached answers (`devscore.py`). Then the investigation of the IMC25 misreading (`investigate.py`), v3.1's doubt rule and its bar (`signals.py`, `bar.py`, `v31.json`), and the confirmation run on fresh messages (`fresh.py`, `confirm.py`, `CONFIRMATION_PLAN.md`, `freeze_v31.py`, `FREEZE_V31.json`). Not covered by the v2 freeze |
| `external/` | A test of v3.1 on messages from outside every source used so far: three public files found online and the gateway smishing file (`ingest.py`, `xls.py`, `build.py`), with its own plan, freeze and paid pass (`PLAN.md`, `freeze.py`, `FREEZE_EXTERNAL.json`, `run.py`). Covered by neither earlier freeze |
| `dev/` | Development after the external test, on sets already seen: other bars for the model's doubt (`bars.py`), a check of a message's link against the named organisation's own domains (`sender.py`, `v32.py`, `V32_DESIGN.md`), and the earlier study's P0 and P1 run on the outside messages from the text alone (`prior.py`). Covered by no freeze; nothing here is a held-out result |
| `outside2/` | A second outside test, run once: v3.2b (with the 21% limit) against v3.1 on legitimate messages from the full Hugging Face file, which its author releases on request, plus smishing and spam families the first outside test did not draw (`ingest.py`, `build.py`), with its own plan, freeze and paid pass (`PLAN.md`, `freeze.py`, `run.py`). The plan and its pass marks were committed before the file was downloaded |
| `outside3/` | A third outside test, frozen (`FREEZE_OUTSIDE3.json`) and run once on 2026-12-13 after a person's labels were stored (`reports/outside3_test.json`, `reports/outside3_findings.md`): v3.3 (v3.2b with short links followed) against v3.1. The messages for the person to label are the 103 legitimate messages of the second outside test and 240 unused messages from the same file, chosen by rule (`sample.py`), on a sheet that shows only a number, the sender and the text (`sheet.py` writes it and reads the labels back; `labels.py` turns the rows into one label per message). The test's messages are the 240 and one gateway smishing message from each family no test has drawn (`build.py`), with its own plan, freeze and paid pass (`PLAN.md`, `freeze.py`, `run.py`) |
| `live/` | Live checks (development, on sets already seen): where a public short link points, asked of the shortening service and of nobody else (`resolve.py`); v3.3, which is v3.2b with that answer used as the link's destination (`check.py`); an organisation's official websites from Wikidata in place of a model's memory (`wikidata.py`); and the scoring of both on messages already run (`dev.py`). Covered by no freeze; nothing here is a held-out result |
| `DEVIATIONS.md` | Every departure from the brief and every look at held-out data |
| `artifacts/` | **Gitignored.** Data, text, caches, model files, per-message outputs |

## Running

```
copy detector\config\paths.example.json detector\config\paths.local.json   (then edit the two paths)
py -m unittest discover -s detector/tests -t .      offline tests
py -m detector.corpus                               training pool and leakage proof
py -m detector.folds
py -m detector.models.tfidf
py -m detector.models.transformer --download        pretrained weights, once
py -m detector.models.transformer --variant both    several hours on a laptop CPU; resumable
py -m detector.subset
```

Then store the model key (see `config/llm.json` for the provider). `py -m detector.setkey` asks for it with
hidden input, saves it as your user environment variable and checks it with the provider for free:

```
py -m detector.setkey                               enter the API key (hidden), save it, check it
py -m detector.pipeline status
py -m detector.pipeline check-key                   free: is the key accepted, can it use the model
py -m detector.pipeline llm-train --limit 20        pilot: 40 paid calls, prints the projected cost
py -m detector.pipeline llm-train                   about 5,300 paid calls on the training subset
py -m detector.pipeline combine                     combiner and thresholds from cached answers
py -m detector.freeze write                         then stop: the freeze is reviewed before evaluating
py -m detector.evaluate                             once; about 1,500 paid calls on the held-out sets
py -m detector.report
```

Every model answer is cached under a hash of the prompt, schema, model and settings, so repeating
a command costs nothing. Spending stops at `spend_cap_usd`: a call is refused before it is made if
its worst-case cost could pass the cap.

`--fake` on `llm-train` and `combine` swaps in an offline keyword stand-in for the model. It is for
checking the plumbing only; its runs are stored under their own tag and never mix with real ones.
After `llm-train --fake` and `combine --fake`, `py -m detector.evaluate --rehearsal` runs the whole
evaluation path on a sample of training messages: no held-out data, no paid call. It fails if the
classifiers do not score near-perfectly on rows they were trained on, which is what predictions
misaligned with labels would look like.

After the evaluation, the v3 decision layer can be re-scored on the answers already cached, and tried on one message:

```
py -m detector.v3.devscore                          no model call; writes reports/v3_dev.json
py -m detector.v3.check --fake "message text"       offline stand-in model, for a look at the output
py -m detector.v3.check --live "message text"       two paid calls, inside the spend cap
```

`devscore` is a development check, not an evaluation: v3 was designed after both held-out sets had been seen.

v3.1 replaces the classifier by the model's own doubt. `check` uses it by default; `--classifier` gives v3 as first built.

```
py -m detector.v3.investigate                       no model call; why the model reads IMC25 smishing as legitimate
py -m detector.v3.bar                               no model call; derives the bar for clearing from the training subset
py -m detector.v3.fresh                             no model call; draws the fresh messages for the confirmation run
py -m detector.v3.confirm --dry                     no model call; counts the calls and estimates the cost
py -m detector.v3.freeze_v31 verify                 checks that nothing moved since the v3.1 freeze
py -m detector.v3.confirm --run                     the paid pass; runs once
py -m detector.v3.confirm --analyse                 no model call; recomputes the result from the cache
```

The confirmation run's messages, bar and pass marks are fixed in `v3/CONFIRMATION_PLAN.md` before it runs.

The external test scores v3.1, unchanged, on legitimate messages with links from three public files and on gateway smishing.
The three files are downloaded by hand into `artifacts/external/` (names, origins and hashes are in `external/ingest.py`).

```
py -m detector.external.ingest                      no model call; checks the downloads against their hashes and normalises them
py -m detector.external.build                       no model call; selects, screens against everything used before, draws the sample
py -m detector.external.run --dry                   no model call; counts the calls and estimates the cost
py -m detector.external.freeze verify               checks that nothing moved since the external-test freeze
py -m detector.external.run --run                   the paid pass; runs once, held to the approved amount
py -m detector.external.run --analyse               no model call; recomputes the result from the cache
py -m detector.external.posthoc.bars                no model call; after-the-fact breakdowns (other bars, kinds of link)
```

Its messages, systems and pass marks are fixed in `external/PLAN.md` before it runs. The result is `reports/external_test.json`;
`reports/external_posthoc.json` holds what was computed afterwards and is marked post hoc wherever it is shown.

Development after the external test (`dev/`). Every figure it writes is a development figure.

```
py -m detector.dev.bars                             no model call; every scored set under other bars for the model's doubt
py -m detector.dev.v32 --dry                        no model call; counts the organisation and pair lookups and estimates the cost
py -m detector.dev.v32 --run                        paid; one lookup per organisation name, one per organisation and domain, then scores
py -m detector.dev.v32 --score                      no model call; scores v3.2 and v3.2b from the cache
py -m detector.dev.prior --dry                      no model call; counts the calls of the earlier study's P0 and P1, text only
py -m detector.dev.prior --probe                    free; asks whether the key can use the earlier study's model
py -m detector.dev.prior --run                      paid; calls gpt-4o with the earlier study's own prompts, then scores
py -m detector.dev.prior --score                    no model call; scores from the cache
```

`dev/prior.py` loads the earlier project's prompt builders from its own files, pinned by hash, and writes nothing there.
It calls a second model (`gpt-4o-2024-08-06`, the earlier study's) through the same cache and under the same spend cap;
`config/llm.json` is unchanged. Results are `reports/dev_bars.json`, `reports/dev_v32.json` and `reports/dev_prior_external.json`;
`reports/dev_findings.md` says, by hand, what they show. `--arms adopted_p0_same_model` adds a control: adopted P0's prompt on the detector's own model.

The second outside test (`outside2/`). Run once on 2026-12-12; all eight pass marks were met, the main one narrowly (see the report's section and `reports/outside2_findings.md`).

```
py -m detector.outside2.ingest                      no model call; reads the downloaded file with the standard library only
py -m detector.outside2.build                       no model call; selects, screens against everything used before, draws the sample
py -m detector.outside2.run --dry                   no model call; counts the calls and estimates the cost
py -m detector.outside2.run --rehearse              free; the whole path with the stand-in model
py -m detector.outside2.freeze write                hashes the plan, the code, the v3.2b rule, the manifest and the messages
py -m detector.outside2.run --run                   the paid pass; runs once, held to the approved amount
py -m detector.outside2.run --analyse               no model call; recomputes the result from the cache
```

The file goes by hand into `artifacts/external_full/hf_full/` (its name and origin are in `outside2/ingest.py`).
The systems and the eight pass marks are fixed in `outside2/PLAN.md`. The result is `reports/outside2_test.json`;
`--run` refuses to start again once it exists, and `--analyse` rebuilds it from the cache without a model call.

The labelling sheet and the third outside test (`outside3/`).

```
py -m detector.outside3.sample                      no model call; chooses the messages to label by rule (about 8 minutes)
py -m detector.outside3.sheet write                 writes artifacts/labelling/labelling_sheet.xlsx and its private key
py -m detector.outside3.build                       no model call; the test's messages: the 240 new ones and the gateway smishing
py -m detector.outside3.run --dry                   no model call; counts the calls and estimates the cost
py -m detector.outside3.run --rehearse              free; the whole path with the stand-in model, made-up labels, no network
py -m detector.outside3.freeze write                hashes the plan, the code, v3.3, the manifests, the messages and the sheet's key
py -m detector.outside3.sheet read <filled file>    checks a filled-in sheet and stores the labels; the first sheet stored is kept
py -m detector.outside3.sheet read --second <file>  a second person's sheet, stored beside it and used only for agreement
py -m detector.outside3.run --run                   the paid pass and the link requests; runs once, after the labels are stored
py -m detector.outside3.run --analyse               no model call, no network; recomputes the result from stored answers
```

The sheet and the key hold message text and stay in `artifacts/labelling/`. The person labelling must not see the key,
the source's flag or any output of the detector; the sheet's first tab tells them how to decide. The systems and the
nine pass marks are fixed in `outside3/PLAN.md`. `--run` refuses to start before the labels are stored, so no output of
the detector on these messages exists when the labels are given. The test has been run: `--run` now refuses, and
`--analyse` reproduces the stored result.

The live checks (`live/`), on messages already run. Development figures only.

```
py -m detector.live.dev --links                     no network, no model call; counts the short links
py -m detector.live.dev --resolve                   network; asks the public shorteners where those links point
                                                    (--fresh asks about every link again)
py -m detector.live.dev --pairs --dry               no model call; counts the new pair lookups and estimates the cost
py -m detector.live.dev --pairs                     paid; the pair lookups for the destinations found
py -m detector.live.dev --wikidata                  network; asks Wikidata for each named organisation's websites (about an hour)
py -m detector.live.dev --score                     no network, no model call; writes reports/dev_live.json
py -m detector.live.resolve <short link>            one link, printed
py -m detector.live.wikidata "<organisation>"       one name, printed
```

`--resolve` contacts a host only if it is on the detector's list of public link shorteners. It reads the status and
the address the shortener points to, never the page, and it never contacts the site a link leads to. A message's
ordinary links are never opened. Answers are stored with the time they were obtained and replayed from there.

A model run stops by itself after 12 failed calls in a row (a bad key, a rejected request, a model
the account cannot use), so a broken setup cannot work through thousands of requests.

## Boundaries

No message text and no dataset is committed to git. No frozen system fetches a message URL: link
outcomes are read from evidence collected once, earlier, and exist only for the 283. The network calls
of the frozen systems are the model API, the one-time downloads (public suffix list, pretrained
weights) and the policy re-check of three official pages (`py -m detector.registry`).

The development package `live/` adds two kinds of request, allowed by the user on 2026-12-12: to a
public link shortener, for the address a short link points to, and to Wikidata, with an organisation's
name. It never contacts the site a link leads to, and it never opens a link that is not a public short link.
