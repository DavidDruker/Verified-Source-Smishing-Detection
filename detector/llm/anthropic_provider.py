"""Claude through the official Anthropic SDK: Amazon Bedrock or the first-party API.

The model is whatever ``config/llm.json`` names. Structured output uses
``output_config.format`` (a JSON schema the API enforces), so the answer is
valid JSON or the call reports why not. Thinking is left adaptive and steered
with ``output_config.effort``; current models reject an explicit "disabled".

A refusal is recorded as a refusal. It is deliberately not retried on another
model: every reported number must come from one named model.
"""

from __future__ import annotations

import time

import anthropic

from .base import LLMRequest, LLMResponse, parse_json


class AnthropicProvider:
    def __init__(self, config: dict):
        self.name = config["provider"]
        self.model = config["model"]
        retries = config.get("max_retries", 6)
        timeout = float(config.get("timeout_s", 180))
        if self.name == "anthropic_bedrock":
            # Amazon Bedrock has two endpoints. "runtime" (bedrock-runtime) takes inference-profile
            # ids such as us.anthropic.<model>; "mantle" takes anthropic.<model>. Which one serves a
            # model depends on the AWS account, so it is a config choice, not a code choice.
            client_class = (anthropic.AnthropicBedrockMantle if config.get("bedrock_endpoint") == "mantle"
                            else anthropic.AnthropicBedrock)
            self.client = client_class(
                aws_region=config["aws_region"],
                aws_profile=config.get("aws_profile"),  # None: the standard AWS chain (AWS_PROFILE) decides
                max_retries=retries,
                timeout=timeout,
            )
        else:
            # Resolves credentials from the environment or an `ant auth login` profile.
            self.client = anthropic.Anthropic(max_retries=retries, timeout=timeout)

    def complete(self, request: LLMRequest) -> LLMResponse:
        started = time.time()
        try:
            message = self.client.messages.create(
                model=self.model,
                max_tokens=request.max_tokens,
                # The instructions are identical for every message in a stage, so they are
                # marked cacheable; below the model's minimum prefix this is silently a no-op.
                system=[{"type": "text", "text": request.system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": request.user}],
                output_config={
                    "effort": request.effort,
                    "format": {"type": "json_schema", "schema": request.schema},
                },
            )
        except anthropic.BadRequestError as exc:
            return self._failed(started, f"bad_request: {exc.message}")
        except anthropic.AuthenticationError as exc:
            raise RuntimeError("authentication failed for the configured Claude credentials") from exc
        except anthropic.PermissionDeniedError as exc:
            raise RuntimeError(f"no permission to call {self.model}: {exc.message}") from exc
        except anthropic.NotFoundError as exc:
            raise RuntimeError(f"model or endpoint not found: {self.model}") from exc
        except anthropic.RateLimitError:
            return self._failed(started, "rate_limited_after_retries")
        except anthropic.APIStatusError as exc:
            return self._failed(started, f"api_status_{exc.status_code}")
        except anthropic.APIConnectionError:
            return self._failed(started, "connection_error")

        text = next((block.text for block in message.content if block.type == "text"), "")
        usage = message.usage
        counts = {
            "input": getattr(usage, "input_tokens", 0) or 0,
            "output": getattr(usage, "output_tokens", 0) or 0,
            "cache_read": getattr(usage, "cache_read_input_tokens", 0) or 0,
            "cache_write": getattr(usage, "cache_creation_input_tokens", 0) or 0,
        }
        data = parse_json(text) if message.stop_reason == "end_turn" else None
        return LLMResponse(
            data=data,
            raw_text=text,
            stop_reason=message.stop_reason or "",
            provider=self.name,
            model=self.model,
            served_model=getattr(message, "model", "") or "",
            usage=counts,
            latency_s=round(time.time() - started, 3),
        )

    def _failed(self, started: float, reason: str) -> LLMResponse:
        return LLMResponse(None, "", "error", self.name, self.model, "", latency_s=round(time.time() - started, 3),
                           error=reason)
