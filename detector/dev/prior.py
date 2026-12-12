"""The earlier study's P0 and P1 on the outside messages, from the text alone. Development comparison.

    py -m detector.dev.prior --dry                 count the calls that are not cached and estimate their cost
    py -m detector.dev.prior --probe               free check that the key can use the earlier study's model
    py -m detector.dev.prior --run [--arms a,b]    pay for the missing calls, then score
    py -m detector.dev.prior --score               score from the cache; no model call

What is run, and what is not
----------------------------
The earlier study scored three systems on its 283 messages with OpenAI's
gpt-4o: frozen P0 (the SmishX reproduction), adopted P0 (P0 plus the
dead-link packet and a three-way label) and adopted P1 (adopted P0 plus
first-party evidence). All three read evidence collected by opening the
message's link. Opening links is not allowed in this build, so the three are
run here the way the earlier project itself ran them on its 209 transfer
messages: the same prompt builders, an empty link packet, and one line saying
that no link tool was attempted. P1's evidence is the earlier project's frozen
snapshot of 21 first-party pages, matched to a message by organisation name.

So these are **text-only** P0 and P1. They are not the systems the paper
scored on the 283, which had link evidence, a brand search and, for P1, a live
first-party search per message.

The prompt builders are loaded from the earlier project's own files, pinned by
SHA-256, and never copied or changed. The model, the single user message, the
output schema and the token limit are the earlier study's. Calls go through
this package's cache and count against the same spend cap.

Writes ``reports/dev_prior_external.json`` (counts and rates only).
"""

from __future__ import annotations

import argparse
import ast
import collections
import hashlib
import json
import sys
import types

import numpy as np

from .. import registry as registry_mod
from .. import stats
from ..external import run as external_run
from ..llm import base as llm_base
from ..llm.openai_provider import OpenAIProvider
from ..paths import PACKAGE_ROOT, artifact, source_path
from ..v3 import bar as bar_mod
from ..v3 import policy
from . import bars, sender, v32

OUT = PACKAGE_ROOT / "reports" / "dev_prior_external.json"
MODEL = "gpt-4o-2024-08-06"  # the snapshot the earlier study's runs were served by
PRICES = {"input": 2.50, "output": 10.00, "cache_read": 1.25, "cache_write": 0.0}  # the earlier study's price snapshot, USD per million tokens
MAX_OUTPUT_TOKENS = 1400
ARMS = ("adopted_p0", "adopted_p1", "frozen_p0")
AS_OF = "2026-12-11T00:00:00+00:00"

# The earlier project's files this run executes or reads, and the SHA-256 each must have.
SOURCES = {
    "prompts": ("ARCH:smishx_full_replication/prompts.py", "c7253a0ad793407d9514b16d620b45ebac034825c2c3e9275079bc36e678568a"),
    "remediation_packet": ("ARCH:smishx_full_replication/remediation_packet.py", "b3bf372b0ad0494a3912620a68ca149683df113bb9c365910026ec72de5b9b69"),
    "three_way_decision": ("ARCH:smishx_full_replication/three_way_decision.py", "fc741aa901a6853dea1b3a0f236d1ea2676ed6859dd746955eeb38c53fae63bf"),
    "model_adapters": ("ARCH:smishx_full_replication/model_adapters.py", "f213e70d594ae282461c9cca5cc2ba55383849c569b67c2496689db661f58482"),
    "evidence": ("SS:research_extension/study/evidence.py", "4bd6ed0d00eeac90c2da4770a07646811a8f00ae5875e929724773c353e723e7"),
    "common": ("SS:research_extension/study/common.py", "bc8fb8df467cf430d8b171c8d7c477c5a9ed2018b9af2aa97302baee3a821f53"),
    "corpus": ("SS:research_extension/data/corpus.jsonl", "73c99deca45ff89f03c60a89513b47d0eb74380003ec75d321f97302fc5d6abd"),
    "organizations": ("SS:research_extension/config/organizations.json", "6c164931f0cd4c07d5439fbec92c73ebdb26cddd98d3b49c5e2c833a0f1d14e3"),
}
# The two lines the earlier project added to its text-only prompts (its study/build_fresh.py).
TEXT_ONLY_P0 = ("\nCollection protocol: text-only base context. URL extraction, browsing, WHOIS, screenshots and brand search "
                "were NOT ATTEMPTED. Number of URLs above counts collected URL artifacts, not visible URLs.")
TEXT_ONLY_ADOPTED = "\nCollection protocol: text-only base context; URL tools and brand search NOT ATTEMPTED."
_PACKAGE = "_earlier_study"


def log(message: str) -> None:
    print(message, flush=True)


# ---- the earlier project's own builders ---------------------------------


def _read(name: str) -> tuple[str, str]:
    spec, expected = SOURCES[name]
    path = source_path(spec)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"{spec} is not the file that was pinned; refusing to run")
    return str(path), data.decode("utf-8")


def _module(name: str, code, namespace: dict | None = None) -> types.ModuleType:
    module = types.ModuleType(f"{_PACKAGE}.{name}")
    module.__package__ = _PACKAGE
    module.__dict__.update(namespace or {})
    sys.modules[module.__name__] = module
    exec(code, module.__dict__)  # compiled from the pinned text; nothing is written beside the source
    return module


def _only(path: str, source: str, names: set[str]):
    """Code for just the named top-level functions and assignments of a file."""

    tree = ast.parse(source)
    keep = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in names)
            or (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets))]
    return compile(ast.Module(body=keep, type_ignores=[]), path, "exec", dont_inherit=True)


def load_builders() -> types.SimpleNamespace:
    """The earlier project's prompt builders, schemas and evidence matcher, from its own pinned files."""

    package = types.ModuleType(_PACKAGE)
    package.__path__ = []
    sys.modules[_PACKAGE] = package
    whole = lambda name: compile(_read(name)[1], _read(name)[0], "exec", dont_inherit=True)
    prompts = _module("prompts", whole("prompts"))
    # Only the schema helper and the binary schema are taken from this file; the rest of it talks to the network.
    adapters = _module("model_adapters", _only(*_read("model_adapters"), {"_schema", "DECISION_FORMAT"}))
    packet = _module("remediation_packet", whole("remediation_packet"))
    three_way = _module("three_way_decision", whole("three_way_decision"))
    _module("common", _only(*_read("common"), {"digest"}), {"json": json, "hashlib": hashlib})
    evidence = _module("evidence", whole("evidence"))
    corpus = [json.loads(line) for line in _read("corpus")[1].splitlines() if line.strip()]
    return types.SimpleNamespace(
        build_detection_prompt=prompts.build_detection_prompt, add_p1_evidence=prompts.add_p1_evidence,
        build_remediated_detection_prompt=packet.build_remediated_detection_prompt,
        build_three_way_block=three_way.build_three_way_block, collapse=three_way.collapse,
        binary_format=adapters.DECISION_FORMAT, three_way_format=three_way.THREE_WAY_DECISION_FORMAT,
        make_packet=evidence.make_packet, corpus=corpus, organizations=json.loads(_read("organizations")[1]))


def prompts_for(uid: str, text: str, b: types.SimpleNamespace) -> tuple[dict[str, str], bool]:
    """The three text-only prompts of one message, and whether P1 was given any first-party evidence."""

    context = {"sms": text, "url_artifacts": [], "extraction": {"brands": [], "urls": []}, "brand_search": {},
               "collection_status": []}
    frozen = b.build_detection_prompt(text, context) + TEXT_ONLY_P0
    adopted = b.build_remediated_detection_prompt(text, context) + "\n" + b.build_three_way_block() + TEXT_ONLY_ADOPTED
    packet = b.make_packet({"case_id": uid, "text": text}, b.organizations, b.corpus, AS_OF)
    p1 = b.add_p1_evidence(adopted, {"first_party": packet["evidence"], "known_scheme": [], "collection_status": packet["collection"]})
    return {"frozen_p0": frozen, "adopted_p0": adopted, "adopted_p1": p1}, bool(packet["evidence"])


def request_for(arm: str, uid: str, prompt: str, b: types.SimpleNamespace) -> llm_base.LLMRequest:
    output = b.binary_format if arm == "frozen_p0" else b.three_way_format
    return llm_base.LLMRequest(stage=f"prior_{arm}", system="", user=prompt, schema=output["schema"], schema_name=output["name"],
                               max_tokens=MAX_OUTPUT_TOKENS, effort="none", item_id=uid)


def verdict(arm: str, response: llm_base.LLMResponse | None, b: types.SimpleNamespace) -> tuple[str | None, str | None]:
    """``(legitimate | malicious | None, three-way label | None)`` from one answer."""

    data = response.data if response is not None else None
    if not data:
        return None, None
    if arm == "frozen_p0":
        return (data.get("category") if data.get("category") in ("malicious", "legitimate") else None), None
    try:
        return b.collapse(data), data.get("label")
    except ValueError:
        return None, None


# ---- the model, called the way the earlier study called it ----------------


class _EarlierShape:
    """Sends the earlier study's request body: one user message, no instructions, no reasoning setting."""

    def __init__(self, client):
        self._client = client

    def post(self, url, *, json, headers):  # noqa: A002 - httpx's own argument name
        body = {"model": json["model"], "store": False, "max_output_tokens": json["max_output_tokens"],
                "input": [{"role": "user", "content": json["input"]}], "text": json["text"]}
        return self._client.post(url, json=body, headers=headers)

    def get(self, *args, **kwargs):
        return self._client.get(*args, **kwargs)


class EarlierProvider(OpenAIProvider):
    def __init__(self, config: dict, *, transport=None):
        super().__init__(config, transport=transport)
        self.client = _EarlierShape(self.client)


def config() -> dict:
    return {**llm_base.load_config(), "model": MODEL, "price_per_mtok": dict(PRICES)}


def build(offline: bool = False) -> llm_base.CachedLLM:
    settings = config()
    if offline:
        return llm_base.CachedLLM(llm_base._OfflineProvider(settings), settings, offline=True)
    return llm_base.CachedLLM(EarlierProvider(settings), settings)


# ---- planning, running, scoring -------------------------------------------


def plan(records: list[dict], b: types.SimpleNamespace, arms: tuple[str, ...]) -> tuple[dict, list[bool]]:
    requests: dict[str, list[llm_base.LLMRequest]] = {arm: [] for arm in arms}
    with_evidence = []
    for record in records:
        prompts, has_evidence = prompts_for(record["uid"], record["item"].text, b)
        with_evidence.append(has_evidence)
        for arm in arms:
            requests[arm].append(request_for(arm, record["uid"], prompts[arm], b))
    return requests, with_evidence


def missing(requests: list[llm_base.LLMRequest], llm: llm_base.CachedLLM) -> list[llm_base.LLMRequest]:
    return [r for r in requests if not llm._path(r.stage, llm_base.cache_key(llm.provider.name, llm.provider.model, r)).exists()]


def estimate(requests: list[llm_base.LLMRequest], output_tokens: int) -> float:
    """Expected cost: four characters a token for the input, a typical answer length for the output."""

    tokens_in = sum((len(r.user) + len(json.dumps(r.schema))) / 4 for r in requests)
    return (tokens_in * PRICES["input"] + len(requests) * output_tokens * PRICES["output"]) / 1_000_000


def dry(arms: tuple[str, ...]) -> dict:
    b = load_builders()
    records = external_run.load_records()
    requests, with_evidence = plan(records, b, arms)
    offline = build(offline=True)
    spend = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))
    out = {"model": MODEL, "messages": len(records), "p1_messages_given_first_party_evidence": int(sum(with_evidence)), "arms": {},
           "spent_usd": spend["spent_usd"], "cap_usd": offline.config["spend_cap_usd"]}
    for arm in arms:
        todo = missing(requests[arm], offline)
        out["arms"][arm] = {"calls_to_pay": len(todo), "estimated_usd": round(estimate(todo, 260 if arm == "frozen_p0" else 340), 2),
                            "upper_bound_usd": round(sum(llm_base.worst_case_cost(r, PRICES) for r in todo), 2)}
    out["estimated_usd"] = round(sum(a["estimated_usd"] for a in out["arms"].values()), 2)
    out["calls_to_pay"] = sum(a["calls_to_pay"] for a in out["arms"].values())
    return out


def probe() -> str:
    from .. import setkey

    setkey.use_stored_key()
    ok, message = EarlierProvider(config()).check_access()
    return ("ok: " if ok else "not available: ") + message


def pay(arms: tuple[str, ...], limit: int | None = None) -> None:
    from .. import setkey

    b = load_builders()
    records = external_run.load_records()
    requests, _ = plan(records, b, arms)
    setkey.use_stored_key()
    llm = build()
    for arm in arms:
        todo = missing(requests[arm], llm)[:limit]
        if not todo:
            log(f"{arm}: nothing to pay")
            continue
        log(f"{arm}: {len(todo)} calls to {MODEL}; spend so far ${llm.meter.spent():.2f} of ${llm.meter.cap:.2f}")
        llm.run_many(todo, workers=llm.config.get("workers", 6),
                     progress=lambda done, total, spent, arm=arm: log(f"  {arm}: {done}/{total} done, spend so far ${spent:.2f}"))
        log(f"{arm}: done; spend so far ${llm.meter.spent():.2f}")


def binary(gold: np.ndarray, cleared: np.ndarray) -> dict:
    return v32.binary(gold, cleared, np.ones(len(gold), dtype=bool))


def score(arms: tuple[str, ...]) -> dict:
    b = load_builders()
    records = external_run.load_records()
    gold = np.array([record["gold"] for record in records])
    strata = np.array([record["stratum"] for record in records])
    requests, with_evidence = plan(records, b, arms)
    offline = build(offline=True)

    systems: dict[str, np.ndarray] = {}
    detail: dict[str, dict] = {}
    for arm in arms:
        responses = offline.run_many(requests[arm], workers=1)
        verdicts = [verdict(arm, r, b) for r in responses]
        answered = np.array([v[0] is not None for v in verdicts])
        if answered.sum() < 0.98 * len(records):
            log(f"{arm}: only {int(answered.sum())} of {len(records)} answers are cached; left out of the comparison")
            continue
        # A message with no answer is not cleared: the earlier study's collapse fails closed.
        systems[arm] = np.array([v[0] == "legitimate" for v in verdicts])
        served = collections.Counter(r.served_model for r in responses if r is not None and r.data)
        detail[arm] = {"unanswered": int((~answered).sum()), "served_models": dict(served),
                       "cost_usd": round(sum(r.cost_usd for r in responses if r is not None), 4)}
        if arm != "frozen_p0":
            labels = np.array([v[1] or "none" for v in verdicts])
            detail[arm]["three_way_by_gold"] = {g: {label: int(((gold == g) & (labels == label)).sum())
                                                    for label in ("phishing", "spam", "legitimate", "none")}
                                                for g in ("ham", "spam", "smishing")}
    # The detector's own answers on the same messages, replayed from the cache.
    registry = registry_mod.default()
    ours = llm_base.build(offline=True)
    sets = bars.load_sets(ours, registry)
    block = sets["external"]
    if [p.item.uid for p in block["processed"]] != [record["uid"] for record in records]:
        raise SystemExit("the replayed messages are not in the order of the outside messages")
    names = v32.all_names(sets)
    lookups, _ = v32.lookups(names, registry, ours)
    lists, _ = v32.cached_lists(names, lookups, registry, ours)
    frozen = bar_mod.clear_below()
    states = [sender.state_of(p, lists)[0] for p in block["processed"]]
    systems["v3.1"] = np.array([policy.decide(p, None, clear_below=frozen).outcome == policy.LEGITIMATE for p in block["processed"]])
    systems["v3.2"] = np.array([sender.decide(p, s, clear_below=frozen) == policy.LEGITIMATE for p, s in zip(block["processed"], states)])
    systems["judgement alone"] = np.array([policy.judgement_label(p) == "ham" for p in block["processed"]])

    right = lambda cleared: np.where(gold == "ham", cleared, ~cleared)
    result = {"schema": "detector.dev_prior_external/1", "development_only": True, "model": MODEL, "messages": len(records),
              "condition": "text only: no link was opened, no brand search; P1 evidence from the earlier project's frozen first-party pages",
              "p1_messages_given_first_party_evidence": {g: int((np.array(with_evidence) & (gold == g)).sum()) for g in ("ham", "spam", "smishing")},
              "sources_sha256": {name: sha for name, (_, sha) in SOURCES.items()}, "arms": detail, "systems": {}, "paired": {}}
    for name, cleared in systems.items():
        result["systems"][name] = {
            "binary": binary(gold, cleared),
            "cleared_by_group": {str(s): {"cleared": int((cleared & (strata == s)).sum()), "of": int((strata == s).sum())} for s in sorted(set(strata))},
            "cleared_by_label": {g: {"cleared": int((cleared & (gold == g)).sum()), "of": int((gold == g).sum())} for g in ("ham", "spam", "smishing")},
        }
    for ours_name in ("v3.1", "v3.2", "judgement alone"):
        for arm in arms:
            if arm in systems:
                test = stats.mcnemar_exact(right(systems[ours_name]), right(systems[arm]))
                result["paired"][f"{ours_name} against {arm}"] = {"only_ours_right": test["only_a_correct"],
                                                                 "only_theirs_right": test["only_b_correct"], "p_value": test["p_value"]}
    result["spend_total_usd"] = json.loads(artifact("llm_cache", "spend.json").read_text(encoding="utf-8"))["spent_usd"]
    OUT.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return result


def _print(result: dict) -> None:
    log(f"{result['messages']} outside messages; {result['condition']}")
    for name, block in result["systems"].items():
        m, c = block["binary"], block["cleared_by_label"]
        log(f"   {name:16s} legit cleared {c['ham']['cleared']}/{c['ham']['of']}  spam cleared {c['spam']['cleared']}/{c['spam']['of']}"
            f"  smishing cleared {c['smishing']['cleared']}/{c['smishing']['of']}  precision {m['precision']:.3f} recall {m['recall']:.3f}"
            f" specificity {m['specificity']:.3f} F1 {m['f1']:.3f}")
    for pair, row in result["paired"].items():
        log(f"   {pair}: only ours right {row['only_ours_right']}, only theirs right {row['only_theirs_right']}, p = {row['p_value']:.4g}")
    for arm, block in result["arms"].items():
        log(f"   {arm}: {block}")
    log(f"total spend ${result['spend_total_usd']:.2f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--dry", "--probe", "--run", "--score"):
        mode.add_argument(flag, action="store_true")
    parser.add_argument("--arms", default=",".join(ARMS))
    parser.add_argument("--limit", type=int, default=None, help="pay for at most this many calls per arm (a trial)")
    args = parser.parse_args()
    arms = tuple(arm for arm in args.arms.split(",") if arm)
    if any(arm not in ARMS for arm in arms):
        raise SystemExit(f"arms are {ARMS}")
    if args.dry:
        print(json.dumps(dry(arms), indent=1))
    elif args.probe:
        log(probe())
    else:
        if args.run:
            pay(arms, args.limit)
        if not args.limit:
            _print(score(ARMS))
            log(f"written {OUT}")


if __name__ == "__main__":
    main()
