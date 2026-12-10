"""The one number v3.1 sets: the bar for clearing a message the model read as legitimate.

    py -m detector.v3.bar      derive it again from the training subset's cached answers (no model call)

A message the model read as legitimate is cleared only when the share it left
for "not legitimate" (its doubt, in whole percent) is under the bar.

The bar is not tuned by hand. It follows the convention the analysis plan fixed
for v2's thresholds: aim for 95% of legitimate training messages cleared. The
bar is the lowest whole percentage at which at least 95% of the training
subset's legitimate messages, weighted to the pool, are cleared. Lower bars are
safer and clear less; this is the safest one that meets the target. The bars
for 90% and 98% are recorded as sensitivity points and decide nothing.

Only the training subset is read. No held-out message or label is touched.
Writes ``detector/v3/v31.json`` (numbers only).
"""

from __future__ import annotations

import json

import numpy as np

from .. import llm_run
from .. import registry as registry_mod
from .. import rules as rules_mod
from ..llm import base as llm_base
from ..paths import PACKAGE_ROOT
from . import policy, signals

PATH = PACKAGE_ROOT / "v3" / "v31.json"
PRIMARY_TARGET = 0.95
SENSITIVITY_TARGETS = (0.90, 0.98)


def cleared(readings, doubts, contradicted, bar: int) -> np.ndarray:
    """Which messages v3.1 clears at ``bar``: read as legitimate, no verified contradiction, doubt under the bar."""

    return np.array([reading == "ham" and not against and doubt is not None and doubt < bar
                     for reading, doubt, against in zip(readings, doubts, contradicted)], dtype=bool)


def choose(readings, doubts, contradicted, is_legitimate, weights, target: float) -> int | None:
    """The lowest bar (1 to 100) at which the weighted share of legitimate messages cleared reaches ``target``."""

    legit = np.asarray(is_legitimate, dtype=bool)
    w = np.asarray(weights, dtype=np.float64)
    for bar in range(1, 101):
        mask = cleared(readings, doubts, contradicted, bar)
        if w[mask & legit].sum() / w[legit].sum() >= target:
            return bar
    return None


def derive() -> dict:
    from ..pipeline import _subset_rows

    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    rows, chosen = _subset_rows()
    processed = llm_run.process(llm_run.train_items(rows), llm, plain=False, registry=registry, log=lambda *_: None)
    if not all(p.facts.available and p.judgement.available for p in processed):
        raise SystemExit("the training subset has messages with no cached model answer; this script never calls the model")
    readings = [policy.judgement_label(p) for p in processed]
    doubts = [signals.doubt_percent(p) for p in processed]
    contradicted = [rules_mod.staff_verdict(p.rules)[0] == rules_mod.VERDICT_CONTRADICTS for p in processed]
    legit = np.array([row["label"] == "ham" for row in rows])
    weights = np.array([entry["weight"] for entry in chosen], dtype=np.float64)

    def at(bar: int) -> dict:
        mask = cleared(readings, doubts, contradicted, bar)
        share = lambda within: float(weights[mask & within].sum() / weights[within].sum())
        return {"legitimate_cleared": share(legit), "malicious_cleared": share(~legit),
                "legitimate_cleared_rows": int((mask & legit).sum()), "malicious_cleared_rows": int((mask & ~legit).sum())}

    primary = choose(readings, doubts, contradicted, legit, weights, PRIMARY_TARGET)
    record = {
        "schema": "detector.v31_bar/1",
        "rule": "a message the model read as legitimate is cleared only when its doubt, in whole percent, is under clear_below",
        "clear_below": primary,
        "target_legitimate_cleared": PRIMARY_TARGET,
        "convention": "lowest whole percentage at which the weighted share of legitimate training messages cleared reaches the target",
        "derived_from": {"set": "training subset", "rows": len(rows), "legitimate_rows": int(legit.sum()), "model": llm_run.run_tag(llm)},
        "at_clear_below": at(primary),
        "sensitivity": {str(target): {"clear_below": bar, **at(bar)}
                        for target in SENSITIVITY_TARGETS
                        for bar in [choose(readings, doubts, contradicted, legit, weights, target)]},
        "grid": {str(bar): at(bar) for bar in (1, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30, 50)},
    }
    PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return record


def load() -> dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def clear_below() -> int:
    """The bar in force, from the committed file."""

    return int(load()["clear_below"])


if __name__ == "__main__":
    record = derive()
    print(f"clear_below = {record['clear_below']}% (target {record['target_legitimate_cleared']:.2f}); at it: {record['at_clear_below']}")
    print("sensitivity:", {k: v["clear_below"] for k, v in record["sensitivity"].items()})
    for bar, row in record["grid"].items():
        print(f"  bar {bar:>3s}%: legitimate cleared {row['legitimate_cleared']:.4f}, malicious cleared {row['malicious_cleared']:.4f}")
