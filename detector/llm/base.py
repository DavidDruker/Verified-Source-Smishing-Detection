"""Provider-agnostic LLM interface: request, response, cache, spend cap, fan-out.

Nothing here knows which provider answers. A provider is any object with
``complete(LLMRequest) -> LLMResponse``; which one is built, and which model it
calls, comes from ``config/llm.json``. Every call is cached under a hash of
everything that can change the answer, so a rerun costs nothing and the frozen
evaluation can be replayed offline.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Protocol

from ..paths import CONFIG_DIR, artifact


class SpendCapReached(RuntimeError):
    """Raised before a paid call that could push spend past the approved cap."""


class RunAborted(RuntimeError):
    """Raised when a batch keeps failing, so that a broken setup does not burn through every request."""


FAILURE_STREAK = 12


@dataclass(frozen=True)
class LLMRequest:
    stage: str  # facts | judgement | plain_baseline | ...
    system: str
    user: str
    schema: dict  # JSON schema of the required answer
    schema_name: str
    max_tokens: int = 4000
    effort: str = "low"
    item_id: str = ""  # message uid; not part of the cache key


@dataclass
class LLMResponse:
    data: dict | None  # parsed JSON answer, or None (refusal, truncation, parse failure)
    raw_text: str
    stop_reason: str
    provider: str
    model: str
    served_model: str
    usage: dict = field(default_factory=dict)  # input, output, cache_read, cache_write
    latency_s: float = 0.0
    cost_usd: float = 0.0
    cached: bool = False
    error: str = ""
    cache_key: str = ""


class Provider(Protocol):
    name: str
    model: str

    def complete(self, request: LLMRequest) -> LLMResponse: ...


def load_config() -> dict:
    return json.loads((CONFIG_DIR / "llm.json").read_text(encoding="utf-8"))


def cache_key(provider: str, model: str, request: LLMRequest) -> str:
    payload = {
        "provider": provider,
        "model": model,
        "stage": request.stage,
        "system": request.system,
        "user": request.user,
        "schema": request.schema,
        "schema_name": request.schema_name,
        "max_tokens": request.max_tokens,
        "effort": request.effort,
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def price(usage: dict, rates: dict) -> float:
    """Cost in USD from token counts and per-million-token rates."""

    return (
        usage.get("input", 0) * rates["input"]
        + usage.get("output", 0) * rates["output"]
        + usage.get("cache_read", 0) * rates.get("cache_read", rates["input"])
        + usage.get("cache_write", 0) * rates.get("cache_write", rates["input"])
    ) / 1_000_000


def worst_case_cost(request: LLMRequest, rates: dict) -> float:
    """An upper bound on what one call can cost: every output token used, input counted generously.

    Two characters per token overstates the input for ordinary text, and the
    dearest input rate is applied, so the real cost stays under this bound and
    the spend cap is a hard limit rather than a target.
    """

    input_tokens = (len(request.system) + len(request.user) + len(json.dumps(request.schema))) / 2 + 200
    input_rate = max(rates["input"], rates.get("cache_write", 0.0))
    return (input_tokens * input_rate + request.max_tokens * rates["output"]) / 1_000_000


class SpendMeter:
    """Cumulative spend, kept on disk across runs, with a hard cap checked before every paid call.

    The running total lives in memory behind a lock and is written to disk
    atomically after every paid call, so a crash loses nothing and a reader
    never sees a half-written file. One process at a time is assumed.
    """

    def __init__(self, cap_usd: float):
        self.cap = cap_usd
        self.path = artifact("llm_cache", "spend.json")
        self.lock = threading.Lock()
        self.reserved = 0.0  # worst-case cost of the calls now in flight
        if self.path.exists():
            self.state = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.state = {"spent_usd": 0.0, "paid_calls": 0, "by_stage": {}}
            self._write()

    def _write(self) -> None:
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.state, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self.path)

    def spent(self) -> float:
        with self.lock:
            return self.state["spent_usd"]

    def reserve_call(self, worst_case_usd: float) -> None:
        """Set aside a call's worst-case cost, or refuse the call if that could pass the cap."""

        with self.lock:
            projected = self.state["spent_usd"] + self.reserved + worst_case_usd
            if projected > self.cap:
                raise SpendCapReached(f"spend cap ${self.cap:.2f} would be exceeded (worst case ${projected:.2f})")
            self.reserved += worst_case_usd

    def settle(self, stage: str, cost: float, usage: dict, worst_case_usd: float) -> None:
        with self.lock:
            self.reserved = max(0.0, self.reserved - worst_case_usd)
            self.state["spent_usd"] = round(self.state["spent_usd"] + cost, 6)
            self.state["paid_calls"] += 1
            block = self.state["by_stage"].setdefault(stage, {"calls": 0, "cost_usd": 0.0, "input": 0, "output": 0,
                                                              "cache_read": 0, "cache_write": 0})
            block["calls"] += 1
            block["cost_usd"] = round(block["cost_usd"] + cost, 6)
            for key in ("input", "output", "cache_read", "cache_write"):
                block[key] += int(usage.get(key, 0))
            self._write()

    def release(self, worst_case_usd: float) -> None:
        with self.lock:
            self.reserved = max(0.0, self.reserved - worst_case_usd)


class _NoMeter:
    """For the offline stand-in: nothing is spent, so nothing is counted."""

    cap = 0.0

    def spent(self) -> float:
        return 0.0

    def reserve_call(self, worst_case_usd: float) -> None: ...

    def settle(self, stage: str, cost: float, usage: dict, worst_case_usd: float) -> None: ...

    def release(self, worst_case_usd: float) -> None: ...


class CachedLLM:
    """A provider wrapped with the response cache and the spend meter."""

    def __init__(self, provider: Provider, config: dict, *, offline: bool = False):
        self.provider = provider
        self.config = config
        self.offline = offline  # True: never call the provider; a cache miss is an error
        self.meter = _NoMeter() if provider.name == "fake" else SpendMeter(config["spend_cap_usd"])

    def _path(self, stage: str, key: str):
        return artifact("llm_cache", stage, key[:2], key + ".json")

    def complete(self, request: LLMRequest) -> LLMResponse:
        key = cache_key(self.provider.name, self.provider.model, request)
        path = self._path(request.stage, key)
        if path.exists():
            stored = json.loads(path.read_text(encoding="utf-8"))
            response = LLMResponse(**stored["response"])
            response.cached = True
            return response
        if self.offline:
            raise RuntimeError(f"offline replay: no cached response for {request.stage}/{request.item_id}")
        bound = worst_case_cost(request, self.config["price_per_mtok"])
        self.meter.reserve_call(bound)
        try:
            response = self.provider.complete(request)
        except Exception:
            self.meter.release(bound)
            raise
        response.cost_usd = price(response.usage, self.config["price_per_mtok"])
        response.cache_key = key
        self.meter.settle(request.stage, response.cost_usd, response.usage, bound)
        if not response.error:  # transient failures are not cached, so a rerun retries them
            path.write_text(
                json.dumps({"item_id": request.item_id, "stage": request.stage,
                            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "response": asdict(response)}, ensure_ascii=False, sort_keys=True),
                encoding="utf-8",
            )
        return response

    def run_many(
        self,
        requests: list[LLMRequest],
        *,
        workers: int = 6,
        progress: Callable[[int, int, float], None] | None = None,
    ) -> list[LLMResponse | None]:
        """Run requests concurrently.

        Stops submitting when the spend cap is reached. Raises ``RunAborted``
        when ``FAILURE_STREAK`` calls in a row fail, which is what a bad key, a
        rejected schema or a missing model looks like: there is no point in
        sending the remaining thousands.
        """

        results: list[LLMResponse | None] = [None] * len(requests)
        stop = threading.Event()
        streak_lock = threading.Lock()
        state = {"streak": 0, "last_error": ""}

        def note(error: str) -> None:
            with streak_lock:
                state["streak"] = state["streak"] + 1 if error else 0
                if error:
                    state["last_error"] = error
                if state["streak"] >= FAILURE_STREAK:
                    stop.set()

        def work(index: int) -> None:
            if stop.is_set():
                return
            try:
                results[index] = self.complete(requests[index])
                note(results[index].error)
            except SpendCapReached:
                stop.set()
            except Exception as exc:  # recorded, never cached
                error = f"{type(exc).__name__}: {str(exc)[:300]}"
                results[index] = LLMResponse(None, "", "error", self.provider.name, self.provider.model, "", error=error)
                if not self.offline:
                    note(error)

        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(work, i) for i in range(len(requests))]
            for _ in concurrent.futures.as_completed(futures):
                done += 1
                if progress and (done % 250 == 0 or done == len(requests)):
                    progress(done, len(requests), self.meter.spent())
        if state["streak"] >= FAILURE_STREAK:
            raise RunAborted(f"{FAILURE_STREAK} calls in a row failed; last error: {state['last_error']}")
        return results


def build_provider(config: dict) -> Provider:
    kind = config["provider"]
    if kind == "fake":
        from .fake_provider import FakeProvider

        return FakeProvider(config)
    if kind in ("anthropic_bedrock", "anthropic"):
        from .anthropic_provider import AnthropicProvider

        return AnthropicProvider(config)
    if kind == "openai":
        from .openai_provider import OpenAIProvider

        return OpenAIProvider(config)
    raise ValueError(f"unknown provider {kind!r}")


def build(offline: bool = False, *, fake: bool = False) -> CachedLLM:
    """The configured model behind the cache. ``fake=True`` swaps in the offline stand-in."""

    config = load_config()
    if fake:
        config = {**config, "provider": "fake", "model": "fake-keyword-model"}
        return CachedLLM(build_provider(config), config)
    if offline:
        provider: Any = _OfflineProvider(config)
    else:
        provider = build_provider(config)
    return CachedLLM(provider, config, offline=offline)


class _OfflineProvider:
    """Carries the configured identity so cache keys match, but can never call out."""

    def __init__(self, config: dict):
        self.name = config["provider"]
        self.model = config["model"]

    def complete(self, request: LLMRequest) -> LLMResponse:  # pragma: no cover - guarded by CachedLLM
        raise RuntimeError("offline provider cannot make calls")


def parse_json(text: str) -> dict | None:
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None
