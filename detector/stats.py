"""Evaluation statistics: confusion-matrix metrics, exact McNemar, bootstrap intervals.

Binary metrics take ``y`` and ``pred`` as boolean arrays where True is the
positive class (malicious, or threat).
"""

from __future__ import annotations

import math

import numpy as np

BOOTSTRAP_SAMPLES = 10_000
BOOTSTRAP_SEED = 20261209


def confusion(y: np.ndarray, pred: np.ndarray) -> dict:
    y, pred = np.asarray(y, dtype=bool), np.asarray(pred, dtype=bool)
    return {"tp": int((y & pred).sum()), "fp": int((~y & pred).sum()),
            "fn": int((y & ~pred).sum()), "tn": int((~y & ~pred).sum())}


def _ratio(a: float, b: float) -> float | None:
    return a / b if b else None


def metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    c = confusion(y, pred)
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    recall, specificity = _ratio(tp, tp + fn), _ratio(tn, tn + fp)
    balanced = (recall + specificity) / 2 if recall is not None and specificity is not None else None
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        **c, "n": tp + fp + fn + tn,
        "recall": recall, "specificity": specificity, "precision": _ratio(tp, tp + fp),
        "balanced_accuracy": balanced, "accuracy": _ratio(tp + tn, tp + fp + fn + tn),
        "mcc": (tp * tn - fp * fn) / denominator if denominator else None,
    }


def bootstrap_ci(y: np.ndarray, pred: np.ndarray, *, samples: int = BOOTSTRAP_SAMPLES, seed: int = BOOTSTRAP_SEED,
                 level: float = 0.95) -> dict:
    """Percentile intervals for the binary metrics, resampling messages with replacement."""

    y, pred = np.asarray(y, dtype=bool), np.asarray(pred, dtype=bool)
    rng = np.random.default_rng(seed)
    index = rng.integers(0, len(y), size=(samples, len(y)))
    ys, ps = y[index], pred[index]
    tp, fp = (ys & ps).sum(axis=1), (~ys & ps).sum(axis=1)
    fn, tn = (ys & ~ps).sum(axis=1), (~ys & ~ps).sum(axis=1)
    with np.errstate(divide="ignore", invalid="ignore"):
        recall, specificity = tp / (tp + fn), tn / (tn + fp)
        series = {
            "recall": recall, "specificity": specificity, "balanced_accuracy": (recall + specificity) / 2,
            "mcc": (tp * tn - fp * fn) / np.sqrt((tp + fp).astype(float) * (tp + fn) * (tn + fp) * (tn + fn)),
        }
    lo, hi = (1 - level) / 2 * 100, (1 + level) / 2 * 100
    out = {}
    for name, values in series.items():
        values = values[np.isfinite(values)]
        out[name] = [float(np.percentile(values, lo)), float(np.percentile(values, hi))] if len(values) else None
    return out


def paired_bootstrap_difference(y: np.ndarray, pred_a: np.ndarray, pred_b: np.ndarray, *,
                                samples: int = BOOTSTRAP_SAMPLES, seed: int = BOOTSTRAP_SEED, level: float = 0.95) -> dict:
    """Interval for (metric of A) minus (metric of B) on the same resampled messages."""

    y, a, b = (np.asarray(v, dtype=bool) for v in (y, pred_a, pred_b))
    rng = np.random.default_rng(seed)
    index = rng.integers(0, len(y), size=(samples, len(y)))
    ys = y[index]

    def parts(pred):
        ps = pred[index]
        with np.errstate(divide="ignore", invalid="ignore"):
            recall = (ys & ps).sum(axis=1) / ys.sum(axis=1)
            specificity = (~ys & ~ps).sum(axis=1) / (~ys).sum(axis=1)
        return recall, specificity, (recall + specificity) / 2

    lo, hi = (1 - level) / 2 * 100, (1 + level) / 2 * 100
    out = {}
    for name, va, vb in zip(("recall", "specificity", "balanced_accuracy"), parts(a), parts(b)):
        delta = (va - vb)[np.isfinite(va - vb)]
        out[name] = {"difference": None, "ci": [float(np.percentile(delta, lo)), float(np.percentile(delta, hi))] if len(delta) else None}
    point_a, point_b = metrics(y, a), metrics(y, b)
    for name in out:
        if point_a[name] is not None and point_b[name] is not None:
            out[name]["difference"] = point_a[name] - point_b[name]
    return out


def mcnemar_exact(correct_a: np.ndarray, correct_b: np.ndarray) -> dict:
    """Exact two-sided McNemar test on paired correctness.

    ``b`` counts messages only A got right, ``c`` messages only B got right.
    Under the null the smaller of the two is Binomial(b + c, 1/2).
    """

    a, b_ = np.asarray(correct_a, dtype=bool), np.asarray(correct_b, dtype=bool)
    only_a, only_b = int((a & ~b_).sum()), int((~a & b_).sum())
    n = only_a + only_b
    if n == 0:
        return {"only_a_correct": 0, "only_b_correct": 0, "p_value": 1.0}
    k = min(only_a, only_b)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return {"only_a_correct": only_a, "only_b_correct": only_b, "p_value": min(1.0, 2 * tail)}


def wilson(successes: int, n: int, level: float = 0.95) -> list[float] | None:
    """Wilson score interval for a proportion."""

    if n == 0:
        return None
    z = {0.90: 1.6448536269514722, 0.95: 1.959963984540054, 0.99: 2.5758293035489004}[level]
    p = successes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def per_class(y: list[str], pred: list[str], labels: tuple[str, ...]) -> dict:
    """Recall and precision per class, plus the confusion table, for three-way labels."""

    table = {true: {guess: 0 for guess in labels} for true in labels}
    for true, guess in zip(y, pred):
        if true in table and guess in table[true]:
            table[true][guess] += 1
    out = {"confusion": table}
    for label in labels:
        support = sum(table[label].values())
        predicted = sum(table[true][label] for true in labels)
        out[label] = {"support": support, "recall": _ratio(table[label][label], support),
                      "precision": _ratio(table[label][label], predicted)}
    return out
