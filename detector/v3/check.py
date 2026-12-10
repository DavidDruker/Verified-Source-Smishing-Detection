"""Check one message, or a list, with the v3 decision layer.

    py -m detector.v3.check --fake "Your parcel is held. Pay the fee at http://example.test/pay"
    py -m detector.v3.check --live "..."     paid: two model calls, inside the spend cap

By default this is v3.1: a message the model read as legitimate is cleared only
when the model's own doubt is under the bar in ``v31.json`` (see ``bar``), and
no text classifier is loaded. ``--classifier`` gives v3 as first built, with the
classifier as second opinion; ``--no-second-opinion`` lets the judgement decide
outright.

Two things differ from the v2 path, besides who decides (see ``policy``):

- The two model calls (facts, judgement) do not depend on each other, so for a
  single message they are sent side by side. The wait is the slower of the two,
  not their sum.
- The transformer is not loaded. The second opinion is the combiner that was
  already fitted without it (TF-IDF, the judgement, the model facts and a few
  message features), at its primary threshold.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import time

import numpy as np

from .. import combiner as combiner_mod
from .. import features as features_mod
from .. import folds as folds_mod
from .. import judgement as judgement_mod
from .. import llm_run
from .. import registry as registry_mod
from .. import rules as rules_mod
from ..facts import deterministic as det_mod
from ..facts import llm_facts as facts_mod
from ..llm import base as llm_base
from . import policy

SECOND_OPINION_VARIANT = "no_transformer"


def labels_from_proba(proba: np.ndarray, thresholds: dict) -> list[str]:
    return [folds_mod.LABELS[i] for i in combiner_mod.decide(proba, thresholds)]


class SecondOpinion:
    """The frozen combiner without the transformer. It never sets an outcome; it can only ask for a second look."""

    def __init__(self, tag: str, registry, *, variant: str = SECOND_OPINION_VARIANT):
        from ..models import tfidf

        self.bundle = combiner_mod.load(tag, variant)
        if "transformer" in self.bundle["groups"]:
            raise ValueError(f"second opinion variant {variant!r} needs the transformer; v3 does not load it")
        self.thresholds = combiner_mod.load_summary(tag)[variant]["thresholds"][0]
        self.tfidf = tfidf.load_final(self.bundle["base_variant"])
        self.registry = registry
        self.variant = variant

    def labels(self, processed: list[llm_run.Processed]) -> list[str]:
        if not processed:
            return []
        logp = self.tfidf([p.item.text for p in processed])
        # The transformer columns are not among this bundle's columns; zeros fill the slots it never reads.
        X = features_mod.matrix(processed, logp, np.zeros_like(logp), self.registry)
        return labels_from_proba(combiner_mod.predict(self.bundle, X), self.thresholds)


def _complete(llm: llm_base.CachedLLM, request: llm_base.LLMRequest) -> llm_base.LLMResponse:
    """One call that never raises: a failure comes back as a response with ``error`` set, and is not cached."""

    try:
        return llm.complete(request)
    except llm_base.SpendCapReached:
        raise
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:300]}"
        return llm_base.LLMResponse(None, "", "error", llm.provider.name, llm.provider.model, "", error=error)


def process_one(item: llm_run.Item, llm: llm_base.CachedLLM, registry) -> tuple[llm_run.Processed, dict]:
    """Facts, both model calls side by side, and the rules, for one message. Returns the timing as well."""

    det = det_mod.extract(item.text, registry, artifacts=item.artifacts, sender=item.sender)
    requests = {
        "facts": facts_mod.build_request(item.text, item.uid, llm.config),
        "judgement": judgement_mod.build_request(det, item.uid, llm.config, item.brand_search),
    }
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(requests)) as pool:
        futures = {stage: pool.submit(_complete, llm, request) for stage, request in requests.items()}
        responses = {stage: future.result() for stage, future in futures.items()}
    waited = time.perf_counter() - started
    facts = facts_mod.from_response(responses["facts"], item.text)
    processed = llm_run.Processed(
        item=item, det=det, facts=facts, judgement=judgement_mod.from_response(responses["judgement"]), plain=None,
        rules=rules_mod.evaluate(det, facts, registry),
        calls={stage: llm_run._call_record(response) for stage, response in responses.items()},
    )
    timing = {"waited_s": round(waited, 3), **{f"{stage}_s": response.latency_s for stage, response in responses.items()}}
    return processed, timing


def check(text: str, llm: llm_base.CachedLLM, *, second: SecondOpinion | None = None, clear_below: int | None = None,
          registry=None, uid: str = "message", sender: dict | None = None, artifacts: list[dict] | None = None,
          brand_search: dict | None = None):
    """The triage of one message: ``(Triage, timing)``. ``clear_below`` turns on the v3.1 doubt rule."""

    registry = registry or registry_mod.default()
    item = llm_run.Item(uid=uid, text=text, sender=sender, artifacts=artifacts, brand_search=brand_search)
    processed, timing = process_one(item, llm, registry)
    opinion = second.labels([processed])[0] if second is not None else None
    return policy.decide(processed, opinion, clear_below=clear_below), timing


def triage_many(processed: list[llm_run.Processed], opinions: list[str | None] | None = None, *,
                clear_below: int | None = None) -> list[policy.Triage]:
    """The triage of messages that have already been processed (for example from cached answers).

    ``opinions=None`` means no classifier was consulted for any of them.
    """

    if opinions is None:
        opinions = [None] * len(processed)
    if len(processed) != len(opinions):
        raise ValueError("one second opinion per message is required (None where the classifier was not run)")
    return [policy.decide(p, opinion, clear_below=clear_below) for p, opinion in zip(processed, opinions)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("text", help="the message to check")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fake", action="store_true", help="use the offline stand-in model: free, and not a real judgement")
    mode.add_argument("--live", action="store_true", help="call the configured model: two paid calls, inside the spend cap")
    rule = parser.add_mutually_exclusive_group()
    rule.add_argument("--classifier", action="store_true", help="v3 as first built: the text classifier is the second opinion")
    rule.add_argument("--no-second-opinion", action="store_true", help="let the judgement decide outright")
    args = parser.parse_args()

    registry = registry_mod.default()
    if args.live:
        from .. import setkey

        setkey.use_stored_key()
    llm = llm_base.build(fake=args.fake)
    second, clear_below = None, None
    if args.classifier:
        try:
            second = SecondOpinion(llm_run.run_tag(llm), registry)
        except FileNotFoundError:
            print("(no fitted second opinion for this model: the judgement decides outright)")
    elif not args.no_second_opinion:
        from . import bar

        clear_below = bar.clear_below()
    triage, timing = check(args.text, llm, second=second, clear_below=clear_below, registry=registry)
    print(policy.render(triage))
    print(f"\nwaited {timing['waited_s']:.1f}s for the model")


if __name__ == "__main__":
    main()
