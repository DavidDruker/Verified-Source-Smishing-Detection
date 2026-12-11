"""After the external test: what other bars would have done, and what the misses look like. No model call.

    py -m detector.external.posthoc.bars

Everything here was computed after the result was known, from the cached
answers of the one paid pass. None of it was in ``external/PLAN.md`` and none
of it changes a pass mark. A bar chosen from these figures would be tuned on
this test and would need fresh messages to confirm.

Writes ``reports/external_posthoc.json`` (counts only, no message text).
"""

from __future__ import annotations

import collections
import json

import numpy as np

from ... import llm_run
from ... import registry as registry_mod
from ...llm import base as llm_base
from ...paths import PACKAGE_ROOT
from ...v3 import bar as bar_mod
from ...v3 import check, confirm, policy, signals
from .. import run as run_mod

OUT = PACKAGE_ROOT / "reports" / "external_posthoc.json"
BARS = (6, 8, 11, 16, 21, 31, 51)  # "cleared when the doubt is under this many percent"
GROUPS = {"legitimate": run_mod.LEGIT, "spam": (run_mod.SPAM,), "smishing": (run_mod.SMISHING,)}
DOUBT_BANDS = (("0-2", 0, 3), ("3-5", 3, 6), ("6-10", 6, 11), ("11-20", 11, 21), ("21+", 21, 101))


def compute() -> dict:
    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    spent = llm.meter.spent()
    records = run_mod.load_records()
    processed, _ = confirm.answers(records, llm, registry)
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    stratum = np.array([record["stratum"] for record in records])
    member = {name: np.isin(stratum, strata) for name, strata in GROUPS.items()}
    reading = np.array([policy.judgement_label(p) or "no answer" for p in processed])
    doubt = np.array([-1 if signals.doubt_percent(p) is None else signals.doubt_percent(p) for p in processed])
    link = np.array([run_mod.link_kind(p) for p in processed])
    offers = np.array([signals.evidence_kind(p) for p in processed])
    frozen = bar_mod.clear_below()

    curve = []
    for bar in BARS:
        outcome = np.array([t.outcome for t in check.triage_many(processed, clear_below=bar)])
        curve.append({"clear_below": bar, "is_the_frozen_bar": bar == frozen,
                      **{f"{name}_cleared": int(((outcome == policy.LEGITIMATE) & mask).sum()) for name, mask in member.items()},
                      **{f"{name}_second_look": int(((outcome == policy.SECOND_LOOK) & mask).sum()) for name, mask in member.items()}})
    outright = np.array([t.outcome for t in check.triage_many(processed)])
    curve.append({"clear_below": None, "is_the_frozen_bar": False,
                  **{f"{name}_cleared": int(((outright == policy.LEGITIMATE) & mask).sum()) for name, mask in member.items()},
                  **{f"{name}_second_look": 0 for name in member}})

    v31 = np.array([t.outcome for t in check.triage_many(processed, clear_below=frozen)])
    read_ok = reading == "ham"
    count = lambda values: dict(sorted(collections.Counter(values.tolist()).items()))
    bands = lambda mask: {label: int((mask & (doubt >= low) & (doubt < high)).sum()) for label, low, high in DOUBT_BANDS}
    return {
        "schema": "detector.external_posthoc/1", "post_hoc": True, "frozen_clear_below": frozen,
        "messages": {name: int(mask.sum()) for name, mask in member.items()},
        "by_bar": curve,
        "doubt_when_read_as_legitimate": {name: {"read_as_legitimate": int((mask & read_ok).sum()), **bands(mask & read_ok)}
                                          for name, mask in member.items()},
        "legitimate_by_link": {kind: {"messages": int((member["legitimate"] & (link == kind)).sum()),
                                      "read_as": count(reading[member["legitimate"] & (link == kind)]),
                                      "v3.1_outcome": count(v31[member["legitimate"] & (link == kind)]),
                                      "doubt_when_read_as_legitimate": bands(member["legitimate"] & (link == kind) & read_ok)}
                               for kind in run_mod.LINK_KINDS},
        "smishing_read_as_legitimate": {"messages": int((member["smishing"] & read_ok).sum()),
                                        "by_link": count(link[member["smishing"] & read_ok]),
                                        "by_what_the_text_offers": count(offers[member["smishing"] & read_ok])},
        "smishing_cleared_by_v3.1": {"messages": int((member["smishing"] & (v31 == policy.LEGITIMATE)).sum()),
                                     "by_link": count(link[member["smishing"] & (v31 == policy.LEGITIMATE)]),
                                     "by_what_the_text_offers": count(offers[member["smishing"] & (v31 == policy.LEGITIMATE)]),
                                     "doubt_percent": sorted(doubt[member["smishing"] & (v31 == policy.LEGITIMATE)].tolist())},
        "smishing_by_link": {kind: {"messages": int((member["smishing"] & (link == kind)).sum()),
                                    "read_as": count(reading[member["smishing"] & (link == kind)])} for kind in run_mod.LINK_KINDS},
        "legitimate_by_what_the_text_offers": {kind: {"messages": int((member["legitimate"] & (offers == kind)).sum()),
                                                      "v3.1_outcome": count(v31[member["legitimate"] & (offers == kind)])}
                                               for kind in sorted(set(offers[member["legitimate"]].tolist()))},
    }


def confirmation_by_bar() -> dict:
    """The same bars on the confirmation run's fresh messages (training-pool sources), split by whether a link is written."""

    registry = registry_mod.default()
    llm = llm_base.build(offline=True)
    spent = llm.meter.spent()
    records = [record for record in confirm.load_records() if record["group"] == "fresh"]
    processed = llm_run.process([record["item"] for record in records], llm, plain=False, registry=registry, log=lambda _: None)
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    stratum = np.array([record["stratum"] for record in records])
    has_link = np.array([p.det.has_link for p in processed])
    groups = {"legitimate": np.isin(stratum, confirm.LEGIT_STRATA), "smishing_intact_text": stratum == confirm.INTACT,
              "smishing_imc25": stratum == "smishing/imc25", "spam_imc25": stratum == "spam/imc25"}
    cells = {f"{name}, {'with' if flag else 'without'} a link": mask & (has_link == flag)
             for name, mask in groups.items() for flag in (True, False)}
    rows = []
    for bar in (*BARS, None):
        outcome = np.array([t.outcome for t in check.triage_many(processed, clear_below=bar)])
        rows.append({"clear_below": bar, **{name: int(((outcome == policy.LEGITIMATE) & mask).sum()) for name, mask in cells.items()}})
    return {"messages": {name: int(mask.sum()) for name, mask in cells.items()}, "cleared_by_bar": rows}


if __name__ == "__main__":
    result = compute()
    result["confirmation_run_messages"] = confirmation_by_bar()
    OUT.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=1))
