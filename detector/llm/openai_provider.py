"""OpenAI through plain HTTPS: the Responses API with a strict JSON schema.

Request and response shapes follow OpenAI's API reference as read on 2026-12-09:

- ``text.format`` carries the JSON schema in strict mode (every field required,
  ``additionalProperties: false`` on every object), so the answer is valid JSON
  for the schema or the response says why not;
- ``reasoning.effort`` steers thinking; the allowed values depend on the model
  (the GPT-6.2 models reject ``none``);
- ``max_output_tokens`` bounds reasoning tokens and visible output together; a
  response that hits it comes back with ``status: "incomplete"``;
- ``store: false`` asks OpenAI not to keep the request as a stored response.

``httpx`` is used directly because no OpenAI SDK is installed. The key is read
from ``OPENAI_API_KEY`` when a call is made and is never logged or cached.

A refusal is recorded as a refusal. It is deliberately not retried on another
model: every reported number must come from one named model.
"""

from __future__ import annotations

import os
import time

import httpx

from .base import LLMRequest, LLMResponse, parse_json

ENDPOINT = "https://api.openai.com/v1/responses"
MODELS_ENDPOINT = "https://api.openai.com/v1/models"
RETRY_STATUS = (408, 409, 429)


class OpenAIProvider:
    def __init__(self, config: dict, *, transport: httpx.BaseTransport | None = None):
        self.name = "openai"
        self.model = config["model"]
        self.retries = config.get("max_retries", 6)
        self.client = httpx.Client(timeout=float(config.get("timeout_s", 180)), transport=transport)
        self.sleep = time.sleep  # replaced in tests

    def _key(self) -> str:
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set")
        return key

    def check_access(self) -> tuple[bool, str]:
        """Ask OpenAI whether the key is accepted and can see the model. A metadata read: nothing is billed."""

        try:
            reply = self.client.get(f"{MODELS_ENDPOINT}/{self.model}", headers={"Authorization": "Bearer " + self._key()})
        except RuntimeError as exc:
            return False, str(exc)
        except httpx.HTTPError as exc:
            return False, f"could not reach OpenAI: {type(exc).__name__}"
        if reply.status_code == 200:
            return True, f"key accepted; {self.model} is available to it"
        code, _ = self._error(reply)
        if reply.status_code == 401:
            return False, "the key was rejected (401 invalid key)"
        if reply.status_code in (403, 404):
            return False, f"the key was accepted but cannot use {self.model} ({reply.status_code} {code})"
        return False, f"unexpected answer from OpenAI ({reply.status_code} {code})"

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
        headers = {"Authorization": "Bearer " + self._key()}
        started = time.time()
        last = "no_attempt"
        for attempt in range(self.retries + 1):
            try:
                reply = self.client.post(ENDPOINT, json=body, headers=headers)
            except httpx.HTTPError as exc:
                last = f"connection_error: {type(exc).__name__}"
            else:
                if reply.status_code == 200:
                    return self._parse(reply.json(), started, attempt)
                code, message = self._error(reply)
                if reply.status_code == 401:
                    raise RuntimeError("authentication failed for the configured OpenAI key")
                if reply.status_code in (403, 404):
                    raise RuntimeError(f"model {self.model} is not available to this key ({reply.status_code} {code})")
                if code == "insufficient_quota":  # arrives as a 429 but waiting does not help
                    raise RuntimeError("the OpenAI account has no remaining quota or credit")
                if reply.status_code == 400:
                    return self._failed(started, f"bad_request: {code}: {message}")
                last = f"api_status_{reply.status_code}: {code}"
                if reply.status_code not in RETRY_STATUS and reply.status_code < 500:
                    break
                wait = reply.headers.get("retry-after", "")
                if attempt < self.retries and wait.replace(".", "", 1).isdigit():
                    self.sleep(min(60.0, float(wait)))
                    continue
            if attempt < self.retries:
                self.sleep(min(30.0, 1.5 * 2**attempt))
        return self._failed(started, last)

    @staticmethod
    def _error(reply: httpx.Response) -> tuple[str, str]:
        try:
            error = reply.json().get("error") or {}
        except ValueError:
            return "", ""
        return str(error.get("code") or error.get("type") or ""), str(error.get("message") or "")[:200]

    def _failed(self, started: float, reason: str) -> LLMResponse:
        return LLMResponse(None, "", "error", self.name, self.model, "", latency_s=round(time.time() - started, 3),
                           error=reason)

    def _parse(self, payload: dict, started: float, retries: int = 0) -> LLMResponse:
        text = ""
        refused = False
        for item in payload.get("output") or []:
            for part in (item.get("content") or []) if item.get("type") == "message" else []:
                if part.get("type") == "output_text":
                    text += part.get("text", "")
                elif part.get("type") == "refusal":
                    refused = True
        usage = payload.get("usage") or {}
        cached = (usage.get("input_tokens_details") or {}).get("cached_tokens", 0) or 0
        counts = {
            "input": max(0, (usage.get("input_tokens") or 0) - cached),
            "output": usage.get("output_tokens") or 0,  # includes reasoning tokens, which are billed as output
            "cache_read": cached,
            "cache_write": 0,
            "reasoning": (usage.get("output_tokens_details") or {}).get("reasoning_tokens", 0) or 0,
            "retries": retries,  # attempts that failed (rate limit, server error, connection) before this answer
        }
        status = payload.get("status") or ""
        if refused:
            stop = "refusal"
        elif status == "completed":
            stop = "end_turn"
        elif status == "incomplete":
            stop = "incomplete:" + str((payload.get("incomplete_details") or {}).get("reason") or "unknown")
        else:
            stop = status or "no_status"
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
