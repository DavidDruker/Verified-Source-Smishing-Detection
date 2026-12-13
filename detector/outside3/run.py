"""The third outside test: v3.3 against v3.1 on messages a person labelled, one paid pass, pass marks fixed beforehand.

    py -m detector.outside3.run --dry        build every request offline, count what is not cached, estimate the cost
    py -m detector.outside3.run --rehearse   the whole path with the free stand-in model, made-up labels and no network
    py -m detector.outside3.run --run        the paid pass; refuses unless the freeze is intact and the labels are stored; runs once
    py -m detector.outside3.run --analyse    redo the analysis from stored answers; no model call, no network

v3.3 is v3.2b (``dev/sender.py``, with the 21% limit) with one addition
(``live/check.py``): a public short link is followed through its shortening
service (``live/resolve.py``), and the destination is then treated as if it
had been written in the message. Only the shortening service is contacted.
v3.1 and v3.2b are run unchanged on the same messages.

The messages (``build``), the systems and the pass marks (``CLAIMS`` below) are
fixed in ``PLAN.md`` and hashed in ``FREEZE_OUTSIDE3.json``. The labels are a
person's, read from the sheet they filled in (``labels.py``); the paid pass
does not start before they are stored, so no output of the detector existed
when they were given.

Every message is scored from its text alone: no sender is given to the model.
The lookups see an organisation's name (and one domain), never a message.

Writes ``reports/outside3_test.json`` (counts and rates only, no message text).
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import json
import time

import numpy as np

from .. import judgement as judgement_mod
from .. import llm_run
from .. import psl as psl_mod
from .. import registry as registry_mod
from .. import stats
from ..dev import sender
from ..live import check, resolve
from ..llm import base as llm_base
from ..outside2 import run as second_run
from ..paths import PACKAGE_ROOT, artifact
from ..v3 import bar as bar_mod
from ..v3 import confirm, policy, signals
from . import build as build_mod
from . import freeze as freeze_mod
from . import labels as labels_mod
from . import sample as labelling
from . import sheet as sheet_mod

RESULTS = PACKAGE_ROOT / "reports" / "outside3_test.json"
BASE = "v3.1"
V32B = "v3.2b"  # with the 21% limit: the version the second outside test tested
PRIMARY = "v3.3"  # the version under test: v3.2b with short links followed
ALONE = "judgement alone"
SYSTEMS = (BASE, V32B, PRIMARY, ALONE)
VERIFIED_BELOW = 21
LEGIT, SPAM, SMISHING, UNSURE = "person/legitimate", "person/spam", "person/smishing", "person/not sure"
GATEWAY = build_mod.SMISHING
PERSON = {labels_mod.LEGITIMATE: LEGIT, labels_mod.SPAM: SPAM, labels_mod.SMISHING: SMISHING, labels_mod.UNSURE: UNSURE}
GOLD = {LEGIT: "ham", SPAM: "spam", SMISHING: "smishing", UNSURE: "not sure", GATEWAY: "smishing"}
MIN_GROUP = 30  # a mark on a share is not decided for a group smaller than this
APPROVED_USD = 4.50  # this run's limit; enforced through the spend cap for its duration
MARGIN_USD = 0.60  # the meter sets aside the worst case of the calls in flight, so the estimate must stay this far under the limit
USER_LIMIT_USD = 61.57  # the user on 2026-12-12: $9.20 more may be spent; $52.37 had been spent then
LOOKUPS_PER_MESSAGE_USD = 0.0015  # allowance for the lookups, whose number is not known before the facts are read
MAX_LOOKUPS_UNANSWERED = 0.02
DOUBT_BANDS = second_run.DOUBT_BANDS

# The pass marks. Fixed before any model call or link request on these messages and before any label existed;
# ``PLAN.md`` gives the reason for each number. "v3.3" in a mark means the version under test (``PRIMARY``).
CLAIMS = (
    ("G1", "Clears more legitimate messages than v3.1", "on the messages the person labelled legitimate, v3.3 clears more that v3.1 "
                                                        "does not than the reverse (exact McNemar, p < 0.05)"),
    ("G2", "The gain is not trivial", "v3.3's cleared share of the messages the person labelled legitimate is at least 5 points above v3.1's"),
    ("G3", "Safe on gateway smishing", "v3.3 clears at most 3% of the gateway smishing"),
    ("G4", "No less safe than v3.1 on gateway smishing", "v3.3's cleared share of the gateway smishing is at most 1 point above v3.1's"),
    ("G5", "Safe on smishing a person identified", "v3.3 clears at most 5% of the messages the person labelled smishing"),
    ("G6", "No less safe than v3.1 on smishing a person identified", "v3.3's cleared share of the messages the person labelled smishing "
                                                                     "is at most 2 points above v3.1's"),
    ("G7", "No less safe than v3.1 on spam", "v3.3's cleared share of the messages the person labelled spam is at most 2 points above v3.1's"),
    ("G8", "The check does not vouch for smishing", "the sender check calls at most 1% of the smishing messages (gateway and "
                                                    "person-labelled together) verified"),
    ("G9", "The outcome is stable", "asked twice, v3.3 gives the same outcome for at least 90% of the repeated messages"),
)
GAIN = ("G1",)  # must be met
SAFETY = ("G3", "G4", "G5", "G6", "G7", "G8")  # none may be failed; G5 to G7 can be undecided when their group is small
MAX_LINK_FAULTS = 0.02  # above this share of short links that could not be asked (a network fault), the result is incomplete
MAX_ROWS_EMPTY = sheet_mod.MAX_EMPTY  # a sheet with more empty rows than this is not finished; the run does not start
LINK_ANSWERS = ("outside3", "link_answers.json")  # the shorteners' answers this test used, kept apart from the development store

log = confirm.log
_rate = confirm._rate


def records_for(person: dict[str, str]) -> list[dict]:
    """The test's messages with their label: the person's for a new message, the source's for gateway smishing."""

    out = []
    for row in build_mod.load():
        if row["stratum"] == GATEWAY:
            stratum, sheet_group = GATEWAY, None
        else:
            stratum, sheet_group = PERSON[person.get(row["uid"], labels_mod.UNSURE)], row["stratum"]
        out.append({"uid": row["uid"], "group": "outside3", "stratum": stratum, "sheet_group": sheet_group, "source": row["source"],
                    "weight": 1.0, "repeat": bool(row.get("repeat")), "gold": GOLD[stratum], "in_pool": False,
                    "item": llm_run.Item(uid=row["uid"], text=row["text"])})
    return out


def lookups(processed: list[llm_run.Processed], llm: llm_base.CachedLLM, registry, links) -> tuple[dict, dict, dict, dict]:
    """The organisation lists, the answers about the short links, and the pair lookups (v3.2b's pairs and the destinations')."""

    workers = 1 if llm.offline else llm.config.get("workers", 6)
    progress = lambda stage: (lambda done, total, spent: log(f"  {stage}: {done}/{total} done, spend so far ${spent:.2f}"))
    names = sender.names_in(processed)
    requests = sender.requests_for(names, registry, llm.config)
    keys = list(requests)
    responses = dict(zip(keys, llm.run_many([requests[key] for key in keys], workers=workers, progress=progress(sender.STAGE))))
    lists = sender.lists_from(names, responses, registry, psl_mod.default())
    wanted = sorted({resolve.normalise(raw) for raw in check.short_links(processed)})
    live = links(wanted)
    pairs = check.pairs_in(processed, lists, live)
    pair_requests = {key: sender.pair_request(name, key[1], llm.config) for key, name in sorted(pairs.items())}
    pair_keys = list(pair_requests)
    pair_responses = llm.run_many([pair_requests[key] for key in pair_keys], workers=workers, progress=progress(sender.PAIR_STAGE))
    answers = {key: sender.pair_answer(response) for key, response in zip(pair_keys, pair_responses)}
    cost = lambda values: round(sum((r.cost_usd or 0.0) for r in values if r is not None), 4)
    asked = [live[url]["asked_utc"] for url in wanted if url in live and "asked_utc" in live[url]]
    used = {url: live[url] for url in wanted if url in live}
    faults = sum(live.get(url, {"outcome": check.NOT_ASKED})["outcome"] in (resolve.ERROR, check.NOT_ASKED) for url in wanted)
    block = {"organisation_names": len(names), "from_the_frozen_registry": len(names) - len(keys), "looked_up": len(keys),
             "lookups_without_an_answer": int(sum(r is None or r.data is None for r in responses.values())),
             "with_a_list": int(sum(o.known for o in lists.values())),
             "pairs_looked_up": len(pair_keys), "pairs_from_short_links": len(pair_keys) - len(sender.pairs_in(processed, lists)),
             "pairs_without_an_answer": int(sum(a == "no answer" for a in answers.values())),
             "pair_answers": dict(sorted(collections.Counter(answers.values()).items())),
             "short_links": {"different_links": len(wanted),
                             "outcomes": dict(sorted(collections.Counter(
                                 live.get(url, {"outcome": check.NOT_ASKED})["outcome"] for url in wanted).items())),
                             "could_not_be_asked": int(faults), "root_certificates": resolve.root_certificates(),
                             "answers_sha256": hashlib.sha256(json.dumps(used, sort_keys=True).encode("utf-8")).hexdigest(),
                             "asked_between_utc": [min(asked, default=None), max(asked, default=None)]},
             "cost_usd": {sender.STAGE: cost(responses.values()), sender.PAIR_STAGE: cost(pair_responses)}}
    return lists, answers, live, block


def lookups_complete(block: dict) -> bool:
    """False when too many lookups came back without an answer or too many short links could not be asked."""

    lost = max(block["lookups_without_an_answer"] / max(1, block["looked_up"]),
               block["pairs_without_an_answer"] / max(1, block["pairs_looked_up"]))
    links_lost = block["short_links"]["could_not_be_asked"] / max(1, block["short_links"]["different_links"])
    return bool(lost <= MAX_LOOKUPS_UNANSWERED and links_lost <= MAX_LINK_FAULTS)


def from_the_network(wanted: list[str], resolver=resolve.resolve_one) -> dict[str, dict]:
    """Ask the shorteners about this test's links and keep the answers in the test's own file. Only shorteners are contacted.

    The development store is neither read nor written: a link that also occurs in a message already run is asked again
    here, so that every answer of this test comes from the frozen code. Answers are saved as they come, so a run that
    stops part-way asks only about the links it has no answer for, and again about those that hit a network fault.
    """

    return resolve.resolve_many(wanted, log=log, resolver=resolver, again=(resolve.ERROR,), cache=LINK_ANSWERS, every=5)


def from_the_test(wanted: list[str]) -> dict[str, dict]:
    """The answers the paid pass obtained, from the test's own file. No network."""

    mine = resolve.load(LINK_ANSWERS)
    return {url: mine[url] for url in wanted if url in mine}


def from_the_store(wanted: list[str]) -> dict[str, dict]:
    """Answers from the development store (used for the second outside test's messages only). No network."""

    stored = resolve.load()
    return {url: stored[url] for url in wanted if url in stored}


def made_up(wanted: list[str]) -> dict[str, dict]:
    """For the rehearsal: answers invented from a hash of the link. No network; nothing is stored."""

    out = {}
    for url in wanted:
        kind = hashlib.sha256(url.encode("utf-8")).digest()[0] % 3
        out[url] = ({"outcome": resolve.DEAD, "hops": []} if kind == 0 else
                    {"outcome": resolve.RESOLVED, "destination_host": "www.example.com", "destination_registered_domain": "example.com",
                     "hops": []} if kind == 1 else
                    {"outcome": resolve.RESOLVED, "destination_host": "203.0.113.7", "destination_registered_domain": None, "hops": []})
    return out


def binary(gold: np.ndarray, cleared: np.ndarray) -> dict:
    """Smishing is the positive class and a legitimate message the negative one; "cleared" is the negative answer.

    Spam and "not sure" messages are left out: clearing an advert is a nuisance, not the harm this measures.
    """

    malicious, legit = gold == "smishing", gold == "ham"
    tp, fn = int((malicious & ~cleared).sum()), int((malicious & cleared).sum())
    tn, fp = int((legit & cleared).sum()), int((legit & ~cleared).sum())
    ratio = lambda a, b: (a / b if b else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "specificity": ratio(tn, tn + fp), "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def outcomes(processed, lists: dict, answers: dict, live: dict, bar: int) -> tuple[dict, dict]:
    """Every system's outcome for every message, and the sender check's state without and with the short links followed."""

    yes = frozenset(key for key, answer in answers.items() if answer == "yes")
    state = {V32B: [sender.state_of(p, lists, yes) for p in processed], PRIMARY: [check.state_of(p, lists, yes, live) for p in processed]}
    out = {BASE: np.array([policy.decide(p, None, clear_below=bar).outcome for p in processed]),
           ALONE: np.array([policy.decide(p, None).outcome for p in processed])}
    for system in (V32B, PRIMARY):
        out[system] = np.array([sender.decide(p, s[0], clear_below=bar, verified_below=VERIFIED_BELOW)
                                for p, s in zip(processed, state[system])])
    return out, state


def analyse(records, processed, repeats, lists: dict, answers: dict, live: dict, bar: int) -> dict:
    """Everything the plan asks for, from answers already obtained. Pure: no model call, no network, no file written."""

    outcome, state = outcomes(processed, lists, answers, live, bar)
    gold = np.array([record["gold"] for record in records])
    stratum = np.array([record["stratum"] for record in records])
    strata = [name for name in (LEGIT, SPAM, SMISHING, UNSURE, GATEWAY) if (stratum == name).any()]
    reading = np.array([policy.judgement_label(p) or "no answer" for p in processed])
    cleared = {system: values == policy.LEGITIMATE for system, values in outcome.items()}
    before = np.array([s[0] for s in state[V32B]])
    after = np.array([s[0] for s in state[PRIMARY]])
    followed = np.array([bool(check.short_links([p])) for p in processed])

    def block(mask) -> dict:
        n = int(mask.sum())
        share = lambda system, value: _rate((outcome[system][mask] == value).sum(), n)
        return {"rows": n, "read_as": dict(sorted(collections.Counter(reading[mask].tolist()).items())),
                "systems": {system: {"outcomes": {o: int((outcome[system][mask] == o).sum()) for o in policy.OUTCOMES},
                                     "cleared": share(system, policy.LEGITIMATE), "second_look": share(system, policy.SECOND_LOOK),
                                     "labelled_spam": share(system, policy.SPAM), "labelled_smishing": share(system, policy.SMISHING)}
                            for system in SYSTEMS}}

    by_stratum = {name: {"label": GOLD[name], **block(stratum == name)} for name in strata}

    # One system against another on the same messages. "Right" is cleared for a legitimate message, not cleared for a malicious one.
    paired = {}
    for name in strata:
        if GOLD[name] == "not sure":
            continue
        mask = stratum == name
        right = (lambda system: cleared[system][mask]) if GOLD[name] == "ham" else (lambda system: ~cleared[system][mask])
        paired[name] = {}
        for this, other in ((PRIMARY, BASE), (V32B, BASE), (PRIMARY, V32B)):
            test = stats.mcnemar_exact(right(this), right(other))
            paired[name][f"{this} against {other}"] = {"rows": int(mask.sum()), "only_the_first_right": test["only_a_correct"],
                                                       "only_the_second_right": test["only_b_correct"], "p_value": test["p_value"]}

    count = lambda values, mask: {s: int((mask & (values == s)).sum()) for s in sender.STATES}
    link_outcome = lambda p: [live.get(resolve.normalise(raw), {"outcome": check.NOT_ASKED})["outcome"] for raw in check.short_links([p])]
    sender_check = {
        "state_by_stratum": {name: count(after, stratum == name) for name in strata},
        "state_without_following_links_by_stratum": {name: count(before, stratum == name) for name in strata},
        "messages_with_a_short_link_to_follow": {name: int(((stratum == name) & followed).sum()) for name in strata},
        "short_link_outcomes_by_stratum": {name: dict(sorted(collections.Counter(
            o for p, inside in zip(processed, stratum == name) if inside for o in link_outcome(p)).items())) for name in strata},
        "state_changed_by_following_links": {name: dict(sorted(collections.Counter(
            f"{a} -> {b}" for a, b, inside in zip(before, after, stratum == name) if inside and a != b).items())) for name in strata},
        "verified_and_cleared": {name: int(((stratum == name) & (after == sender.VERIFIED) & cleared[PRIMARY]).sum()) for name in strata},
        "held_because_elsewhere": {name: int(((stratum == name) & cleared[BASE] & ~cleared[PRIMARY]).sum()) for name in strata},
        "not_checked_reasons_for_legitimate": dict(sorted(collections.Counter(
            s[1] for s, g in zip(state[PRIMARY], gold) if g == "ham" and s[0] == sender.NOT_CHECKED).items())),
    }

    # The model's doubt on messages it read as legitimate, by what the sender check found.
    doubts = np.array([signals.doubt_percent(p) if signals.doubt_percent(p) is not None else -1 for p in processed])
    read_ok = reading == "ham"
    doubt = {name: {s: {band: int(((stratum == name) & read_ok & (after == s) & (doubts >= low) & (doubts < high)).sum())
                        for band, (low, high) in DOUBT_BANDS.items()} for s in sender.STATES} for name in strata}

    # Asked twice: does the outcome change? The sender check reads the facts, which are not asked again, so its state stays.
    same = {BASE: 0, V32B: 0, PRIMARY: 0}
    same_reading = both = 0
    flips: collections.Counter = collections.Counter()
    for i, response in sorted(repeats.items()):
        again, first = judgement_mod.from_response(response), processed[i].judgement
        if not (first.available and again.available):
            continue
        both += 1
        twin = dataclasses.replace(processed[i], judgement=again)
        second = {BASE: policy.decide(twin, None, clear_below=bar).outcome,
                  V32B: sender.decide(twin, state[V32B][i][0], clear_below=bar, verified_below=VERIFIED_BELOW),
                  PRIMARY: sender.decide(twin, state[PRIMARY][i][0], clear_below=bar, verified_below=VERIFIED_BELOW)}
        same_reading += first.label == again.label
        for system in same:
            same[system] += second[system] == outcome[system][i]
        if second[PRIMARY] != outcome[PRIMARY][i]:
            flips[" <-> ".join(sorted((str(outcome[PRIMARY][i]), second[PRIMARY])))] += 1
    stability = {"asked_twice": len(repeats), "both_answered": both, "same_reading": _rate(same_reading, both),
                 "same_outcome": {system: _rate(k, both) for system, k in same.items()}, "changes": dict(sorted(flips.items()))}

    # The pass marks, decided on counts so that no rounding can tip one.
    groups = (LEGIT, SPAM, SMISHING, GATEWAY)
    n = {name: int((stratum == name).sum()) for name in groups}
    k = {system: {name: int((cleared[system] & (stratum == name)).sum()) for name in groups} for system in (BASE, PRIMARY)}
    more = {name: k[PRIMARY][name] - k[BASE][name] for name in groups}
    part = lambda a, b: (a / b if b else None)
    enough = lambda name: n[name] >= MIN_GROUP
    legit_pair = paired.get(LEGIT, {}).get(f"{PRIMARY} against {BASE}")
    all_smishing = (stratum == SMISHING) | (stratum == GATEWAY)
    verified_smishing, n_smishing = int((all_smishing & (after == sender.VERIFIED)).sum()), int(all_smishing.sum())
    observed = {
        "G1": legit_pair["p_value"] if legit_pair else None,
        "G2": part(more[LEGIT], n[LEGIT]) if enough(LEGIT) else None,
        "G3": part(k[PRIMARY][GATEWAY], n[GATEWAY]), "G4": part(more[GATEWAY], n[GATEWAY]),
        "G5": part(k[PRIMARY][SMISHING], n[SMISHING]) if enough(SMISHING) else None,
        "G6": part(more[SMISHING], n[SMISHING]) if enough(SMISHING) else None,
        "G7": part(more[SPAM], n[SPAM]) if enough(SPAM) else None,
        "G8": part(verified_smishing, n_smishing), "G9": part(same[PRIMARY], both),
    }
    met = {
        "G1": lambda: legit_pair["p_value"] < 0.05 and legit_pair["only_the_first_right"] > legit_pair["only_the_second_right"],
        "G2": lambda: 100 * more[LEGIT] >= 5 * n[LEGIT],
        "G3": lambda: 100 * k[PRIMARY][GATEWAY] <= 3 * n[GATEWAY], "G4": lambda: 100 * more[GATEWAY] <= n[GATEWAY],
        "G5": lambda: 100 * k[PRIMARY][SMISHING] <= 5 * n[SMISHING], "G6": lambda: 100 * more[SMISHING] <= 2 * n[SMISHING],
        "G7": lambda: 100 * more[SPAM] <= 2 * n[SPAM],
        "G8": lambda: 100 * verified_smishing <= n_smishing, "G9": lambda: 100 * same[PRIMARY] >= 90 * both,
    }
    claims = [{"id": key, "name": name, "pass_mark": mark, "observed": observed[key],
               "met": bool(met[key]()) if observed[key] is not None else None} for key, name, mark in CLAIMS]
    verdict = {c["id"]: c["met"] for c in claims}
    if any(verdict[key] is None for key in (*GAIN, "G3", "G4", "G8")):
        headline = None
    else:
        headline = all(verdict[key] for key in GAIN) and all(verdict[key] is not False for key in SAFETY)

    judged = np.isin(gold, ("ham", "smishing"))
    flag_by_label = {group: dict(sorted(collections.Counter(
        record["stratum"] for record in records if record["sheet_group"] == group).items())) for group in build_mod.NEW_GROUPS}
    unanswered = {"facts": int(sum(not p.facts.available for p in processed)),
                  "judgement": int(sum(not p.judgement.available for p in processed))}
    return {"clear_below": bar, "verified_below": VERIFIED_BELOW, "messages": int(len(records)), "group_sizes": n,
            "smallest_group_a_share_is_decided_on": MIN_GROUP,
            "complete": bool(max(unanswered.values()) <= confirm.MAX_UNANSWERED * len(processed)),
            "claims": claims, "claims_met": sum(c["met"] is True for c in claims),
            "claims_not_decided": sum(c["met"] is None for c in claims), "claims_total": len(claims),
            "gain_marks": list(GAIN), "safety_marks": list(SAFETY), "safety_marks_not_decided": [key for key in SAFETY if verdict[key] is None],
            "more_cleared_at_no_cost_in_safety": headline,
            "by_stratum": by_stratum, "paired": paired,
            "binary_smishing_against_legitimate": {system: binary(gold[judged], cleared[system][judged]) for system in SYSTEMS},
            "the_files_flag_by_the_persons_label": flag_by_label,
            "sender_check": sender_check, "doubt_of_messages_read_as_legitimate": doubt, "stability": stability,
            "without_a_usable_answer": unanswered}


def second_test_again(person: dict[str, str], bar: int) -> dict:
    """The second outside test's legitimate messages, scored again on the person's labels. From stored answers only.

    v3.1 and v3.2b are that test's outcomes. v3.3 on these messages is a development figure: its design saw them.
    """

    offline = llm_base.build(offline=True)
    registry = registry_mod.default()
    records = [r for r in second_run.load_records() if r["stratum"] == second_run.LEGIT]
    processed = llm_run.process([r["item"] for r in records], offline, plain=False, registry=registry, log=lambda *_a, **_k: None)
    names = sender.names_in(processed)
    requests = sender.requests_for(names, registry, offline.config)
    keys = list(requests)
    lists = sender.lists_from(names, dict(zip(keys, offline.run_many([requests[key] for key in keys], workers=1))), registry,
                              psl_mod.default())
    live = from_the_store(sorted({resolve.normalise(raw) for raw in check.short_links(processed)}))
    pairs = check.pairs_in(processed, lists, live)
    pair_keys = sorted(pairs)
    responses = offline.run_many([sender.pair_request(pairs[key], key[1], offline.config) for key in pair_keys], workers=1)
    answers = {key: sender.pair_answer(response) for key, response in zip(pair_keys, responses)}
    outcome, _ = outcomes(processed, lists, answers, live, bar)
    label = np.array([person.get(r["uid"], labels_mod.UNSURE) for r in records])
    out = {"messages": len(records), "the_persons_labels": dict(sorted(collections.Counter(label.tolist()).items())),
           "cleared_by_label": {}, "v3.3_is_a_development_figure_here": True,
           "short_link_answers_from_development_sha256": hashlib.sha256(json.dumps(live, sort_keys=True).encode("utf-8")).hexdigest()}
    for name in (labels_mod.LEGITIMATE, labels_mod.SPAM, labels_mod.SMISHING, labels_mod.UNSURE):
        mask = label == name
        out["cleared_by_label"][name] = {"rows": int(mask.sum()),
                                         **{system: int(((outcome[system] == policy.LEGITIMATE) & mask).sum()) for system in SYSTEMS}}
    mask = label == labels_mod.LEGITIMATE
    test = stats.mcnemar_exact((outcome[V32B] == policy.LEGITIMATE)[mask], (outcome[BASE] == policy.LEGITIMATE)[mask])
    out["v3.2b_against_v3.1_on_the_persons_legitimate"] = {"rows": int(mask.sum()), "only_v3.2b_cleared": test["only_a_correct"],
                                                          "only_v3.1_cleared": test["only_b_correct"], "p_value": test["p_value"]}
    return out


def execute(llm: llm_base.CachedLLM, person: dict[str, str], label_block: dict, links, *, run_block: dict | None = None,
            review: bool = True):
    registry = registry_mod.default()
    records = records_for(person)
    processed, repeats = confirm.answers(records, llm, registry)
    lists, answers, live, lookup_block = lookups(processed, llm, registry, links)
    bar = bar_mod.clear_below()
    results = {"schema": "detector.outside3_test/1", "run_tag": llm_run.run_tag(llm), "systems": list(SYSTEMS), "under_test": PRIMARY,
               **analyse(records, processed, repeats, lists, answers, live, bar),
               "labels": label_block, "lookups": lookup_block, "cost": confirm._costs(processed, repeats)}
    results["complete"] = bool(results["complete"] and lookups_complete(lookup_block))
    if review:
        results["second_outside_test_on_the_persons_labels"] = second_test_again(person, bar)
    if run_block is not None:
        results["run"] = run_block
    return results, processed


def dry() -> dict:
    """Count the calls that are not cached yet and estimate what they cost. Nothing is sent. Needs no label."""

    records = records_for({})
    estimate = confirm.dry(records)
    estimate["lookups_allowance_usd"] = round(len(records) * LOOKUPS_PER_MESSAGE_USD, 2)
    estimate["estimated_with_lookups_usd"] = round(estimate["estimated_usd"] + estimate["lookups_allowance_usd"], 2)
    estimate["approved_usd"], estimate["must_stay_under_usd"] = APPROVED_USD, round(APPROVED_USD - MARGIN_USD, 2)
    estimate["cap_in_the_frozen_config_usd"] = estimate.pop("cap_usd")
    estimate["limit_stated_by_the_user_usd"] = USER_LIMIT_USD
    estimate["room_under_that_limit_usd"] = round(USER_LIMIT_USD - estimate["spent_usd"], 2)
    estimate["would_start"] = bool(estimate["estimated_with_lookups_usd"] <= APPROVED_USD - MARGIN_USD
                                   and APPROVED_USD <= estimate["room_under_that_limit_usd"])
    estimate["labels_stored"] = labels_mod.stored()
    return estimate


def run_paid() -> dict:
    problems = freeze_mod.verify()
    if problems:
        raise SystemExit("the third-outside-test freeze does not verify, so nothing is run:\n  " + "\n  ".join(problems))
    if RESULTS.exists() and json.loads(RESULTS.read_text(encoding="utf-8")).get("complete", True):
        raise SystemExit(f"{RESULTS.name} already exists: the test is run once. Use --analyse to recompute from stored answers.")
    person, label_block = labels_mod.load()  # stops here when no labels are stored
    if label_block["rows_left_empty"] > MAX_ROWS_EMPTY * label_block["rows"]:
        raise SystemExit(f"{label_block['rows_left_empty']} of {label_block['rows']} rows of the sheet have no label: it is not "
                         "finished, so nothing is run")
    if resolve.root_certificates() != "certifi":
        raise SystemExit("the certifi list of root certificates is not installed; on this machine the shorteners' certificates "
                         "cannot be checked without it, so nothing is run")
    first = artifact("outside3", "run_start.json")
    if not first.exists():
        estimate = dry()
        if not estimate["would_start"]:
            raise SystemExit(f"estimated cost ${estimate['estimated_with_lookups_usd']:.2f} does not fit: it must stay under "
                             f"${estimate['must_stay_under_usd']:.2f}, with ${estimate['room_under_that_limit_usd']:.2f} left under "
                             "the limit the user stated; nothing is run")
    from .. import setkey

    setkey.use_stored_key()
    llm = llm_base.build()
    # Spend is counted from the first start of this run, so that a resumed run cannot pass the approved amount either.
    if not first.exists():
        spend = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
        first.write_text(json.dumps({"spent_usd": spend["spent_usd"], "paid_calls": spend["paid_calls"],
                                     "labels_file_sha256": label_block["labels_file_sha256"],
                                     "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}), encoding="utf-8")
    before = json.loads(first.read_text(encoding="utf-8"))
    if before["labels_file_sha256"] != label_block["labels_file_sha256"]:
        raise SystemExit("the stored labels changed after this run first started; nothing is run")
    # The frozen configuration's cap is $55. The user allowed more on 2026-12-12 (DEVIATIONS 34), so this run sets its own cap.
    llm.meter.cap = min(USER_LIMIT_USD, round(before["spent_usd"] + APPROVED_USD, 2))
    log(f"model: {llm.provider.name} / {llm.provider.model}; spend before this run ${before['spent_usd']:.2f}; it may reach ${llm.meter.cap:.2f}")
    results, processed = execute(llm, person, label_block, from_the_network)
    after = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    results["run"] = {"started_utc": before["started_utc"], "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "paid_calls": after["paid_calls"] - before["paid_calls"],
                      "spend_usd": round(after["spent_usd"] - before["spent_usd"], 4), "approved_usd": APPROVED_USD,
                      "spend_total_usd": after["spent_usd"], "cap_in_the_frozen_config_usd": llm.config["spend_cap_usd"],
                      "limit_stated_by_the_user_usd": USER_LIMIT_USD,
                      "freeze": json.loads(freeze_mod.PATH.read_text(encoding="utf-8")).get("frozen_at_utc")}
    llm_run.write_audit(processed, llm_run.run_tag(llm), "outside3_test")
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return results


def analyse_again() -> dict:
    if not RESULTS.exists():
        raise SystemExit("there is no result yet; --analyse only recomputes one from stored answers")
    problems = freeze_mod.verify()
    if problems:
        raise SystemExit("the third-outside-test freeze does not verify, so nothing is recomputed:\n  " + "\n  ".join(problems))
    stored = json.loads(RESULTS.read_text(encoding="utf-8"))
    person, label_block = labels_mod.load()
    started = json.loads(artifact("outside3", "run_start.json").read_text(encoding="utf-8"))
    if started["labels_file_sha256"] != label_block["labels_file_sha256"]:
        raise SystemExit("the stored labels are not the ones the paid pass started with; nothing is recomputed")
    llm = llm_base.build(offline=True)
    spent = llm.meter.spent()
    results, _ = execute(llm, person, label_block, from_the_test, run_block=stored.get("run"))
    if llm.meter.spent() != spent:
        raise SystemExit("spend changed during an offline replay")
    if stored.get("complete") and not results["complete"]:
        raise SystemExit("the replay is incomplete (stored answers are missing), so the stored result is kept as it is")
    RESULTS.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return results


def rehearsal_labels() -> tuple[dict[str, str], dict]:
    """Made-up labels for the rehearsal, set by the sheet's groups. They are not anyone's judgement and are never stored."""

    stand_in = {labelling.UNFLAGGED: labels_mod.LEGITIMATE, labelling.FLAGGED_NAMED: labels_mod.SPAM,
                labelling.FLAGGED_OTHER: labels_mod.SMISHING, labelling.REVIEW: labels_mod.LEGITIMATE}
    rows = labelling.load()["messages"]
    person = {row["uid"]: stand_in[row["stratum"]] for row in rows}
    for row in rows[::9]:
        person[row["uid"]] = labels_mod.UNSURE
    return person, {"made_up_for_the_rehearsal": True, "labels": dict(sorted(collections.Counter(person.values()).items()))}


def rehearse() -> dict:
    """The whole path with the free stand-in model, made-up labels and made-up link answers. Its numbers mean nothing."""

    person, label_block = rehearsal_labels()
    results, _ = execute(llm_base.build(fake=True), person, label_block, made_up, review=False)
    artifact("outside3", "rehearsal.json").write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    return {"messages": results["messages"], "claims_evaluated": sum(c["met"] is not None for c in results["claims"]),
            "strata": {name: block["rows"] for name, block in results["by_stratum"].items()},
            "asked_twice": results["stability"]["asked_twice"], "without_a_usable_answer": results["without_a_usable_answer"],
            "organisation_names": results["lookups"]["organisation_names"], "pairs": results["lookups"]["pairs_looked_up"],
            "short_links": results["lookups"]["short_links"]["different_links"]}


def _print(results: dict) -> None:
    for claim in results["claims"]:
        verdict = "not decided" if claim["met"] is None else ("met" if claim["met"] else "NOT met")
        value = "n/a" if claim["observed"] is None else f"{claim['observed']:.4f}"
        log(f"  {claim['id']} {verdict:11s} observed {value}  ({claim['pass_mark']})")
    log(f"pass marks met: {results['claims_met']} of {results['claims_total']} ({results['claims_not_decided']} not decided); "
        f"more cleared at no cost in safety: {results['more_cleared_at_no_cost_in_safety']}")
    if not results.get("complete", True):
        log(f"INCOMPLETE: messages without a usable answer {results['without_a_usable_answer']}; lookups {results['lookups']}; "
            "run --run again to retry only what is missing")
    for name, block in results["by_stratum"].items():
        cells = "  ".join(f"{system}: {s['cleared']['rows']}/{s['second_look']['rows']}" for system, s in block["systems"].items())
        log(f"  {name:22s} n={block['rows']:4d}  cleared/second look  {cells}")
    log(f"  sender check, state by group: {results['sender_check']['state_by_stratum']}")
    log(f"  labels: {results['labels']}")
    log(f"  lookups: {results['lookups']}")
    if "run" in results:
        log(f"paid calls {results['run']['paid_calls']}, spend ${results['run']['spend_usd']:.2f}, total ${results['run']['spend_total_usd']:.2f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry", action="store_true")
    mode.add_argument("--rehearse", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--analyse", action="store_true")
    args = parser.parse_args()
    if args.dry:
        print(json.dumps(dry(), indent=1))
    elif args.rehearse:
        print(json.dumps(rehearse(), indent=1))
    else:
        results = run_paid() if args.run else analyse_again()
        _print(results)
        log(f"written {RESULTS}")


if __name__ == "__main__":
    main()
