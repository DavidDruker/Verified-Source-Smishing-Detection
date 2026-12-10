"""Training-side pipeline: model calls on the training subset, then the combiner.

    py -m detector.pipeline status
    py -m detector.pipeline llm-train --limit 20      pilot: 40 paid calls, prints the projected cost
    py -m detector.pipeline llm-train                 the full subset (paid; stops at the spend cap)
    py -m detector.pipeline combine                   fit the combiner and thresholds from cached answers

Add ``--fake`` to either command to use the offline stand-in model instead of
the configured one. Fake runs are stored under their own tag and never mix with
real ones. Nothing in this file touches a held-out set.
"""

from __future__ import annotations

import argparse
import collections
import json

import numpy as np

from . import combiner as combiner_mod
from . import features as features_mod
from . import folds as folds_mod
from . import llm_run
from . import registry as registry_mod
from . import setkey
from . import subset as subset_mod
from .corpus import load_pool
from .llm import base as llm_base
from .paths import PACKAGE_ROOT, artifact

MANIFEST = PACKAGE_ROOT / "manifests" / "combiner_manifest.json"


def _subset_rows(limit: int | None = None):
    pool = {row["uid"]: row for row in load_pool()}
    chosen = subset_mod.load()
    if limit:
        # A pilot takes the same number from every stratum, so its cost per call is representative.
        by_stratum = collections.defaultdict(list)
        for entry in chosen:
            by_stratum[entry["stratum"]].append(entry)
        per = max(1, limit // len(by_stratum))
        chosen = [entry for name in sorted(by_stratum) for entry in by_stratum[name][:per]]
    rows = [pool[entry["uid"]] for entry in chosen]
    return rows, chosen


def cmd_llm_train(args) -> None:
    llm = llm_base.build(fake=args.fake)
    rows, chosen = _subset_rows(args.limit)
    print(f"model: {llm.provider.name} / {llm.provider.model}; messages: {len(rows)}; "
          f"calls: {2 * len(rows)} (facts + judgement); spend so far ${llm.meter.spent():.2f} of cap ${llm.meter.cap:.2f}")
    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False)
    tag = llm_run.run_tag(llm)
    llm_run.write_audit(processed, tag, "train_subset" if not args.limit else "train_pilot")
    usage = llm_run.usage_summary(processed)
    print(json.dumps(usage, indent=1))
    offered = sum(p.facts.quotes_offered for p in processed)
    dropped = sum(p.facts.quotes_dropped for p in processed)
    print(f"facts unavailable: {sum(not p.facts.available for p in processed)}; "
          f"judgement unavailable: {sum(not p.judgement.available for p in processed)}; "
          f"quotes offered {offered}, dropped as non-literal {dropped} ({dropped / max(offered, 1):.1%})")
    reasons = collections.Counter(f"{stage}: {answer.unavailable_reason}" for p in processed
                                  for stage, answer in (("facts", p.facts), ("judgement", p.judgement)) if not answer.available)
    if reasons:  # refusals and cut-off answers are cached as such; raise the token limit if "max_tokens" shows up
        print("why answers are unavailable:", json.dumps(dict(reasons), indent=1))
    if args.limit:
        per_message = sum(block["cost_usd"] for block in usage.values()) / max(len(rows), 1)
        total = len(subset_mod.load())
        print(f"pilot cost per message ${per_message:.4f}; projected for the full subset of {total}: ${per_message * total:.2f}")
    print(f"total spend so far ${llm.meter.spent():.2f}")


def rule_table(processed, labels: list[str], weights: list[float]) -> dict:
    """How often each rule fired on training messages, by true label. This is the rules' training precision."""

    table: dict[str, dict] = {}
    for p, label, weight in zip(processed, labels, weights):
        for result in p.rules:
            block = table.setdefault(result.rule, {"fired": 0, "by_label": collections.Counter(), "weighted_by_label": collections.Counter()})
            if result.fired:
                block["fired"] += 1
                block["by_label"][label] += 1
                block["weighted_by_label"][label] += weight
    for block in table.values():
        block["by_label"] = dict(block["by_label"])
        block["weighted_by_label"] = {k: round(v, 2) for k, v in block["weighted_by_label"].items()}
    return table


def cmd_combine(args) -> None:
    registry = registry_mod.default()
    llm = llm_base.build(fake=True) if args.fake else llm_base.build(offline=True)
    tag = llm_run.run_tag(llm)
    rows, chosen = _subset_rows()
    uids = [row["uid"] for row in rows]
    fold_of = folds_mod.load()
    y = np.array([folds_mod.LABEL_INDEX[row["label"]] for row in rows])
    w = np.array([entry["weight"] for entry in chosen], dtype=np.float64)
    fold = np.array([fold_of[uid] for uid in uids])
    core = np.array([bool(row["in_core_ablation"]) for row in rows])

    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False, log=lambda *_: None)
    missing_facts = sum(not p.facts.available for p in processed)
    missing_judgement = sum(not p.judgement.available for p in processed)
    print(f"tag {tag}: {len(rows)} subset rows; without model facts {missing_facts}; without judgement {missing_judgement}")
    if (missing_facts or missing_judgement) > 0.02 * len(rows) and not args.allow_missing:
        raise SystemExit("more than 2% of the subset has no cached model answer: run `llm-train` first "
                         "(or pass --allow-missing to fit anyway)")

    X = features_mod.matrix(processed, features_mod.oof_scores("tfidf", "all", uids),
                            features_mod.oof_scores("transformer", "all", uids), registry)
    X_core = None
    if (artifact("models", "transformer", "core", "oof_logp.npy")).exists():
        core_uids = [uid for uid, keep in zip(uids, core) if keep]
        core_processed = [p for p, keep in zip(processed, core) if keep]
        X_core = np.zeros_like(X)
        X_core[core] = features_mod.matrix(core_processed, features_mod.oof_scores("tfidf", "core", core_uids),
                                           features_mod.oof_scores("transformer", "core", core_uids), registry)
    else:
        print("core-pool transformer not trained yet: the no_extended_sources ablation is skipped for now")
    summary = combiner_mod.fit_all(X, y, w, fold, core, X_core, tag)

    labels = [row["label"] for row in rows]
    # How the full combiner behaves, out of fold, on messages with and without a readable link.
    # Legitimate messages with a link are rare in training and common in the held-out 283.
    predicted = combiner_mod.decide(np.load(artifact("combiner", tag, "full_oof.npy")), summary["full"]["thresholds"][0])
    has_link = np.array([bool(p.det.urls) for p in processed])

    def called(mask: np.ndarray) -> dict:
        if not mask.any():
            return {"n": 0}
        return {"n": int(mask.sum()), **{f"called_{label}": round(float(w[mask & (predicted == index)].sum() / w[mask].sum()), 4)
                                         for label, index in folds_mod.LABEL_INDEX.items()}}

    slices = {f"{label}_{name}": called((y == index) & mask) for label, index in folds_mod.LABEL_INDEX.items()
              for name, mask in (("with_readable_link", has_link), ("without_readable_link", ~has_link))}
    manifest = {
        "schema": "detector.combiner/1", "run_tag": tag, "model": {"provider": llm.provider.name, "model": llm.provider.model},
        "subset_rows": len(rows), "rows_without_model_facts": missing_facts, "rows_without_judgement": missing_judgement,
        "hparams": combiner_mod.HPARAMS, "specificity_targets": list(combiner_mod.SPECIFICITY_TARGETS),
        "feature_names": [name for _, name in features_mod.names()],
        "variants": summary,
        "rules_on_training_subset": rule_table(processed, labels, w.tolist()),
        "quotes": {"offered": sum(p.facts.quotes_offered for p in processed),
                   "dropped_non_literal": sum(p.facts.quotes_dropped for p in processed)},
        "judgement_alone_on_subset": judgement_alone(processed, y, w),
        "training_oof_by_link": slices,
    }
    target = MANIFEST if not args.fake else artifact("combiner", tag, "manifest_fake.json")
    target.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    primary = summary["full"]["thresholds"][0]
    print(f"primary thresholds (specificity target {primary['specificity_target']}): "
          f"t_smishing={primary['t_smishing']:.4f}, t_spam={primary['t_spam']:.4f}")
    print("training out-of-fold at primary thresholds:", json.dumps(summary["full"]["training_oof"][str(primary["specificity_target"])], indent=1))
    print("rules on the training subset:", json.dumps(manifest["rules_on_training_subset"], indent=1))
    print(f"written {target}")


def judgement_alone(processed, y: np.ndarray, w: np.ndarray) -> dict:
    """Weighted agreement of the model's own label with the training label (no test data)."""

    index = {"phishing": combiner_mod.SMISHING, "spam": combiner_mod.SPAM, "legitimate": combiner_mod.HAM}
    predicted = np.array([index.get(p.judgement.label, -1) for p in processed])
    available = predicted >= 0
    if not available.any():
        return {"available": 0}
    rate = lambda mask, hit: float(w[mask & hit].sum() / w[mask].sum()) if (mask & available).any() else None
    return {
        "available": int(available.sum()),
        "smishing_recall": rate(available & (y == combiner_mod.SMISHING), predicted == combiner_mod.SMISHING),
        "ham_kept_as_ham": rate(available & (y == combiner_mod.HAM), predicted == combiner_mod.HAM),
        "spam_called_spam": rate(available & (y == combiner_mod.SPAM), predicted == combiner_mod.SPAM),
    }


def cmd_status(args) -> None:
    def present(*parts):
        return artifact(*parts).exists()

    config = llm_base.load_config()
    spend_path = artifact("llm_cache", "spend.json")
    spend = json.loads(spend_path.read_text(encoding="utf-8")) if spend_path.exists() else {"spent_usd": 0.0, "paid_calls": 0}
    lines = {
        "configured model": f"{config['provider']} / {config['model']}",
        "spend": f"${spend['spent_usd']:.2f} of cap ${config['spend_cap_usd']:.2f} in {spend['paid_calls']} paid calls",
        "tf-idf (all, core)": [present("models", "tfidf", v, "record.json") for v in ("all", "core")],
        "transformer (all, core)": [present("models", "transformer", v, "record.json") for v in ("all", "core")],
        "training subset": present("subset", "train_subset.json"),
        "combiner manifest": MANIFEST.exists(),
        "freeze": (PACKAGE_ROOT / "FREEZE.json").exists(),
        "evaluation results": (PACKAGE_ROOT / "reports" / "results.json").exists(),
    }
    print(json.dumps(lines, indent=1))


def cmd_check_key(args) -> None:
    """Confirm the configured key works and can see the configured model, without a paid call."""

    config = llm_base.load_config()
    provider = llm_base.build_provider(config)
    if not hasattr(provider, "check_access"):
        raise SystemExit(f"no free access check exists for provider {config['provider']!r}; the pilot is the first real test")
    ok, detail = provider.check_access()
    print(f"{config['provider']} / {config['model']}: {detail}")
    raise SystemExit(0 if ok else 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("llm-train")
    p.add_argument("--limit", type=int, default=None, help="pilot: about this many messages, spread over the strata")
    p.add_argument("--fake", action="store_true")
    p.set_defaults(run=cmd_llm_train)
    p = sub.add_parser("combine")
    p.add_argument("--fake", action="store_true")
    p.add_argument("--allow-missing", action="store_true")
    p.set_defaults(run=cmd_combine)
    p = sub.add_parser("status")
    p.set_defaults(run=cmd_status)
    p = sub.add_parser("check-key")
    p.set_defaults(run=cmd_check_key)
    args = parser.parse_args()
    if setkey.use_stored_key():
        print("using the API key saved for this Windows user (newer than the one this terminal started with)")
    args.run(args)


if __name__ == "__main__":
    main()
