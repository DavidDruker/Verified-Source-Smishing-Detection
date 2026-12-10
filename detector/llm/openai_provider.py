"""OpenAI through plain HTTPS (Responses API with a strict JSON schema).

NOT EXERCISED IN THIS BUILD. The evaluation ran on one provider; this file
exists so the adapter is provider-agnostic in fact and not only in name. Before
relying on it, run the adapter smoke test against it. It uses ``httpx`` directly
because no OpenAI SDK is installed; the key is read from ``OPENAI_API_KEY`` and
never logged.
"""

from __future__ import annotations

import os
import time

import httpx

from .base import LLMRequest, LLMResponse, parse_json

ENDPOINT = "https://api.openai.com/v1/responses"


class OpenAIProvider:
    def __init__(self, config: dict):
        self.name = "openai"
        self.model = config["model"]
        self.retries = config.get("max_retries", 6)
        self.timeout = float(config.get("timeout_s", 180))
        if not os.environ.get("OPENAI_API_KEY"):
            raise RuntimeError("OPENAI_API_KEY is not set")

    def complete(self, request: LLMRequest) -> LLMResponse:
        body = {
            "model": self.model,
            "instructions": request.system,
            "input": request.user,
            "max_output_tokens": request.max_tokens,
            "reasoning": {"effort": request.effort},
            "text": {"format": {"type": "json_schema", "name": request.schema_name, "schema": request.schema,
                                "strict": True}},
            "store": False,
        }
        headers = {"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]}
        started = time.time()
        last = "no_attempt"
        for attempt in range(self.retries + 1):
            try:
                reply = httpx.post(ENDPOINT, json=body, headers=headers, timeout=self.timeout)
            except httpx.HTTPError:
                last = "connection_error"
            else:
                if reply.status_code == 200:
                    return self._parse(reply.json(), started)
                last = f"api_status_{reply.status_code}"
                if reply.status_code not in (408, 409, 429) and reply.status_code < 500:
                    break
            time.sleep(min(30.0, 1.5 * 2**attempt))
        return LLMResponse(None, "", "error", self.name, self.model, "", latency_s=round(time.time() - started, 3),
                           error=last)

    def _parse(self, payload: dict, started: float) -> LLMResponse:
        text = ""
        refused = False
        for item in payload.get("output", []):
            for part in item.get("content", []) if item.get("type") == "message" else []:
                if part.get("type") == "output_text":
                    text += part.get("text", "")
                elif part.get("type") == "refusal":
                    refused = True
        usage = payload.get("usage", {})
        cached = (usage.get("input_tokens_details") or {}).get("cached_tokens", 0)
        counts = {
            "input": max(0, usage.get("input_tokens", 0) - cached),
            "output": usage.get("output_tokens", 0),
            "cache_read": cached,
            "cache_write": 0,
        }
        status = payload.get("status", "")
        stop = "refusal" if refused else ("end_turn" if status == "completed" else status or "incomplete")
        return LLMResponse(
            data=parse_json(text) if stop == "end_turn" else None,
            raw_text=text,
            stop_reason=stop,
            provider=self.name,
            model=self.model,
            served_model=payload.get("model", ""),
            usage=counts,
            latency_s=round(time.time() - started, 3),
        )
