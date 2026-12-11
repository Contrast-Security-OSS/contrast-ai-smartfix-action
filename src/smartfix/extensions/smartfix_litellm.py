# -
# #%L
# SmartFix LiteLLM with Prompt Caching
# %%
# Copyright (C) 2025 Contrast Security, Inc.
# %%
# This work is a derivative of Google's ADK LiteLlm class, which is
# Copyright 2025 Google LLC and licensed under the Apache License, Version 2.0.
# Original source: https://github.com/google/adk-python
# %%
# Contact: support@contrastsecurity.com
# License: Commercial
# NOTICE: This Software and the patented inventions embodied within may only be
# used as part of Contrast Security's commercial offerings. Even though it is
# made available through public repositories, use of this Software is subject to
# the applicable End User Licensing Agreement found at
# https://www.contrastsecurity.com/enduser-terms-0317a or as otherwise agreed
# between Contrast Security and the End User. The Software may not be reverse
# engineered, modified, repackaged, sold, redistributed or otherwise used in a
# way not consistent with the End User License Agreement.
# #L%
#

from typing import List, AsyncGenerator
import asyncio
import json
import os
import random

import litellm
from google.adk.models.lite_llm import LiteLlm, _get_completion_inputs
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from litellm import Message
from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler
from pydantic import Field
from opentelemetry import context as otel_context
from opentelemetry.trace import StatusCode

from src.smartfix.domains.providers import CONTRAST_CLAUDE_SONNET_4_5
from src.smartfix.domains.telemetry import otel_provider
from src.smartfix.domains.telemetry import smartfix_metrics
from src.smartfix.clients.byo_usage_client import UsageEventCallback
from src.smartfix.shared.exceptions import TokenBalanceExhaustedError
from src.config import get_config
from src.utils import debug_log, log
from src.smartfix.extensions.gateway_token_provider import GatewayTokenError

# GenAI semantic convention metrics (OTel spec: gen-ai-metrics)
# Lazily initialised so that get_meter() is called after initialize_otel() has installed
# the real MeterProvider.  Module-level creation runs before initialize_otel(), which means
# get_meter() would return a no-op meter from the SDK default and all record() calls would
# be silently discarded.
_token_usage_histogram = None
_operation_duration_histogram = None


class GatewayAuthError(Exception):
    """The LLM gateway rejected a freshly exchanged token."""


GATEWAY_AUTH_MESSAGE = (
    "LLM gateway rejected the token twice (HTTP 401). Check CONTRAST_CI_LLM_AUTH and the gateway's JWT settings."
)

UNPRICED_MODEL_INFO = {
    "input_cost_per_token": 0.0,
    "output_cost_per_token": 0.0,
    "cache_read_input_token_cost": 0.0,
    "cache_creation_input_token_cost": 0.0,
}


def _scrub_exception(error: Exception, redact) -> None:
    """Redact a bearer from an exception in place, so callers that log str(error) can't leak it."""
    for attr in ("message", "body"):
        value = getattr(error, attr, None)
        if isinstance(value, str):
            setattr(error, attr, redact(value))
    error.args = tuple(redact(a) if isinstance(a, str) else a for a in error.args)
    # litellm raises mapped errors inside except blocks; the chained raw error can echo the bearer
    # and would be printed in tracebacks and OTel exception.stacktrace.
    error.__cause__ = None
    error.__context__ = None
    error.__suppress_context__ = True


def _get_token_usage_histogram():
    global _token_usage_histogram
    if _token_usage_histogram is None:
        _token_usage_histogram = otel_provider.get_meter("smartfix.litellm").create_histogram(
            name="gen_ai.client.token.usage",
            unit="{token}",
            description="Number of input and output tokens used.",
        )
    return _token_usage_histogram


def _get_operation_duration_histogram():
    global _operation_duration_histogram
    if _operation_duration_histogram is None:
        _operation_duration_histogram = otel_provider.get_meter("smartfix.litellm").create_histogram(
            name="gen_ai.client.operation.duration",
            unit="s",
            description="GenAI operation duration.",
        )
    return _operation_duration_histogram


# Suppress LiteLLM's "Give Feedback" and "LiteLLM.Info" messages unless debugging
litellm.suppress_debug_info = os.environ.get("DEBUG_MODE", "").lower() != "true"


def _drop_rejected_temperature(error: Exception, completion_args: dict, additional_args: dict) -> bool:
    """Drop temperature from this call and later ones when the model rejected it.

    Newer Claude models reject temperature. Matching the error instead of the model name
    also covers gateway aliases and future models. Returns True when the call should be retried.
    """
    if (isinstance(error, litellm.BadRequestError) and "temperature" in completion_args
            and "temperature" in str(error).lower()):
        completion_args.pop("temperature")
        additional_args.pop("temperature", None)
        return True
    return False


def _derive_system(model: str) -> str:
    """Map a LiteLLM model string to the OTel gen_ai.system attribute value."""
    if model == CONTRAST_CLAUDE_SONNET_4_5:
        return "contrast"
    m = model.lower()
    if m.startswith("contrast/"):
        return "contrast"
    if m.startswith("anthropic/") or m.startswith("claude"):
        return "anthropic"
    if m.startswith("bedrock/"):
        return "aws.bedrock"
    if m.startswith("gemini/") or m.startswith("google/"):
        return "google"
    if m.startswith("azure/"):
        return "azure"
    # Fallback: use prefix before '/', or 'unknown' for models without a provider prefix.
    if "/" in model:
        return model.split("/")[0]
    return "unknown"


class TokenCostAccumulator:
    """Accumulator for tracking token usage and costs across multiple LLM calls."""

    def __init__(self):
        self.reset()

    def reset(self):
        """Reset all accumulated values to zero."""
        # Token counts
        self.total_new_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0

        # Costs
        self.total_new_input_cost = 0.0
        self.total_cache_read_cost = 0.0
        self.total_cache_write_cost = 0.0
        self.total_output_cost = 0.0

        # Call count
        self.call_count = 0

    def add_usage(self, input_tokens: int, output_tokens: int, cache_read_tokens: int,
                  cache_write_tokens: int, new_input_cost: float, cache_read_cost: float,
                  cache_write_cost: float, output_cost: float) -> None:
        """Add usage statistics from a single LLM call."""
        # Accumulate tokens
        self.total_new_input_tokens += input_tokens
        self.total_output_tokens += output_tokens
        self.total_cache_read_tokens += cache_read_tokens
        self.total_cache_write_tokens += cache_write_tokens

        # Accumulate costs
        self.total_new_input_cost += new_input_cost
        self.total_cache_read_cost += cache_read_cost
        self.total_cache_write_cost += cache_write_cost
        self.total_output_cost += output_cost

        # Increment call count
        self.call_count += 1

    @property
    def total_tokens(self):
        """Calculate total tokens across all types."""
        return (self.total_new_input_tokens + self.total_output_tokens
                + self.total_cache_read_tokens + self.total_cache_write_tokens)

    @property
    def total_input_cost(self):
        """Calculate total input cost (new + cache read + cache write)."""
        return self.total_new_input_cost + self.total_cache_read_cost + self.total_cache_write_cost

    @property
    def total_cost(self):
        """Calculate total cost across all operations."""
        return self.total_input_cost + self.total_output_cost

    @property
    def cache_savings(self):
        """Calculate total cache savings (what cache reads would have cost at regular price)."""
        if self.total_cache_read_tokens == 0:
            return 0.0
        # Estimate regular input cost per token from new input cost
        if self.total_new_input_tokens > 0:
            regular_cost_per_token = self.total_new_input_cost / self.total_new_input_tokens
            return self.total_cache_read_tokens * (
                regular_cost_per_token - (self.total_cache_read_cost / self.total_cache_read_tokens)
            )
        return 0.0

    @property
    def cache_savings_percentage(self):
        """Calculate cache savings as a percentage of what input cost would have been without caching."""
        if self.total_cache_read_tokens == 0:
            return 0.0
        savings = self.cache_savings
        total_input_without_cache = self.total_input_cost + savings
        if total_input_without_cache > 0:
            return (savings / total_input_without_cache) * 100
        return 0.0


class SmartFixLiteLlm(LiteLlm):
    """SmartFix LiteLlm with automatic prompt caching and comprehensive cost analysis.

    This class extends the base LiteLlm to automatically apply prompt caching
    and provide detailed cost analysis for all LLM interactions:
    - Automatic caching: Applies cache_control to system, user, and assistant messages
    - Complete cost tracking: Captures costs for both streaming and non-streaming calls
    - Cache-aware pricing: Uses model-specific pricing including cache read/write costs
    - Comprehensive metrics: Token usage, cache efficiency, and cost savings

    Supported providers:
    - Direct Anthropic API: Uses cache_control on message content
    - Bedrock Claude models: Uses cache_control on message content

    Example usage:
    ```python
    # Bedrock Claude - Works with all features and cost tracking
    model = SmartFixLiteLlm(model="bedrock/us.anthropic.claude-3-7-sonnet-20250219-v1:0")

    # Direct Anthropic - Works with all features and cost tracking
    model = SmartFixLiteLlm(model="anthropic/claude-3-7-sonnet-20250219")

    # OpenAI - works with cost tracking (no caching applied)
    model = SmartFixLiteLlm(model="openai/gpt-4o")

    # Other models - work normally with cost tracking
    model = SmartFixLiteLlm(model="gemini/gemini-1.5-pro")
    ```
    """

    cost_accumulator: TokenCostAccumulator = Field(default_factory=TokenCostAccumulator)
    """Accumulator for tracking token usage and costs across multiple LLM calls."""

    def __init__(
        self,
        model: str,
        on_usage_event: "UsageEventCallback | None" = None,
        **kwargs,
    ):
        super().__init__(model=model, **kwargs)
        debug_log(f"SmartFixLiteLlm initialized with model: {model}")
        # Store system prompt for use with Contrast models
        self._system_prompt = kwargs.get('system')
        self._on_usage_event = on_usage_event

        # Snapshot the current OTel context so chat spans created during LLM calls are
        # always children of the fix-vulnerability span, regardless of whatever ADK-internal
        # spans (call_llm, invocation, etc.) may be active at call time.
        self._otel_context = otel_context.get_current()

        # Load retry configuration from config
        config = get_config()
        self._max_retries = config.LLM_MAX_RETRIES
        self._initial_retry_delay = config.LLM_INITIAL_RETRY_DELAY_SECONDS
        self._retry_multiplier = config.LLM_RETRY_MULTIPLIER

    def _add_cache_control_to_message(self, message: dict) -> None:
        """Add cache_control to message content for Anthropic API compatibility.

        Applies cache_control to the content array within each message, which is
        the documented format for Anthropic's prompt caching feature.
        """
        config = get_config()

        # Skip if prompt caching is disabled or using Contrast LLM
        if not config.ENABLE_ANTHROPIC_PROMPT_CACHING or config.USE_CONTRAST_LLM:
            debug_log("Prompt caching disabled or using Contrast LLM, skipping cache_control addition")
            return

        if isinstance(message, dict) and 'content' in message:
            content = message['content']
            if isinstance(content, str):
                debug_log("Adding cache_control flag to message content str")
                # Convert string content to array format with cache_control
                message['content'] = [
                    {
                        "type": "text",
                        "text": content,
                        "cache_control": {"type": "ephemeral"}
                    }
                ]
            elif isinstance(content, list):
                # Add cache_control to existing content array
                for item in content:
                    if isinstance(item, dict):
                        debug_log("Adding cache_control flag to message content list")
                        item['cache_control'] = {"type": "ephemeral"}

    def _ensure_system_message_for_contrast(self, messages: List[Message]) -> List[Message]:
        """Ensure we have a system message for Contrast/Bedrock models."""
        system_prompt = self._system_prompt
        if not system_prompt:
            debug_log("No stored system prompt, returning messages unchanged")
            return messages

        # Check if we have any system message
        has_system = False
        has_developer = False

        for msg in messages:
            if isinstance(msg, dict):
                role = msg.get('role')
            elif hasattr(msg, 'role'):
                role = getattr(msg, 'role')
            else:
                continue

            if role == 'system':
                has_system = True
            elif role == 'developer':
                has_developer = True

        debug_log(f"Message analysis: has_system={has_system}, has_developer={has_developer}")

        # For Contrast models, ensure we have system message and remove any developer messages
        if not has_system and not has_developer:
            debug_log("No system or developer message found, adding system message")
            system_message = {
                'role': 'system',
                'content': system_prompt
            }
            messages = [system_message] + list(messages)
        elif not has_system and has_developer:
            debug_log("Developer message found but no system message, adding system message for Contrast")
            # Add system message with actual prompt
            system_message = {
                'role': 'system',
                'content': system_prompt
            }
            # Add decoy developer message to prevent LiteLLM from moving system message
            decoy_developer = {
                'role': 'developer',
                'content': [{'type': 'text', 'text': ''}]
            }

            # Filter out original developer messages to avoid duplicates
            filtered_messages = []
            for msg in messages:
                if isinstance(msg, dict):
                    role = msg.get('role')
                elif hasattr(msg, 'role'):
                    role = getattr(msg, 'role')
                else:
                    role = None

                # Skip developer messages - we'll use our empty decoy instead
                if role != 'developer':
                    filtered_messages.append(msg)

            messages = [system_message, decoy_developer] + filtered_messages

        return messages

    def _apply_role_conversion_and_caching(self, messages: List[Message]) -> None:  # noqa: C901
        """Convert developer->system for non-OpenAI models and apply caching.

        This prevents LiteLLM's internal role conversion that strips cache_control fields.
        """
        model_lower = self.model.lower()
        debug_log(f"_apply_role_conversion_and_caching called with model: {self.model}")

        # Early return for Contrast LLM model - server-side caching is automatic, no client-side
        # cache_control breakpoints or role conversion needed.
        if self.model == CONTRAST_CLAUDE_SONNET_4_5:
            debug_log(f"Contrast LLM model detected: {self.model} - skipping caching and role conversion")
            return

        # Early return if model doesn't support caching
        if not (("bedrock/" in model_lower and "claude" in model_lower)
                or ("anthropic/" in model_lower and "bedrock/" not in model_lower)):
            debug_log(f"Model {self.model} does not support caching, returning early")
            return

        debug_log(f"Model {self.model} supports caching, proceeding with role conversion")

        cache_control_calls = 0  # Counter to limit cache control calls to 4

        if ("bedrock/" in model_lower and "claude" in model_lower):
            # Bedrock Claude: Convert developer->system and add cache_control
            debug_log(f"Processing as Bedrock model: {self.model}")
            for i, message in enumerate(messages):
                if cache_control_calls >= 4:
                    break

                if isinstance(message, dict):
                    role = message.get('role')
                elif hasattr(message, 'role'):
                    role = getattr(message, 'role', None)
                    # Convert to dict for easier manipulation
                    if hasattr(message, '__dict__'):
                        message_dict = message.__dict__.copy()
                        messages[i] = message_dict
                        message = message_dict
                        role = message.get('role')
                else:
                    continue

                # Convert developer->system and add cache_control in one step
                if role == 'developer':
                    debug_log(f"Converting message {i} from 'developer' to 'system'")
                    if isinstance(message, dict):
                        message['role'] = 'system'  # Prevent LiteLLM conversion
                        # Add cache_control to content instead of message
                        self._add_cache_control_to_message(message)
                        cache_control_calls += 1
                        debug_log(f"Message {i} converted to system role with cache control")

                # Add cache_control to user and assistant messages as well
                elif role in ['user', 'assistant']:
                    debug_log(f"Configure cache control for {role} message {i}")
                    if isinstance(message, dict):
                        # Add cache_control to content instead of message
                        self._add_cache_control_to_message(message)
                        cache_control_calls += 1

        elif ("anthropic/" in model_lower and "bedrock/" not in model_lower):
            # Direct Anthropic API: Just add cache_control (developer role is fine)
            debug_log(f"Processing as direct Anthropic model: {self.model}")
            for i, message in enumerate(messages):
                if cache_control_calls >= 4:
                    break

                if isinstance(message, dict):
                    role = message.get('role')
                elif hasattr(message, 'role'):
                    role = getattr(message, 'role', None)
                    # Convert to dict for easier manipulation
                    if hasattr(message, '__dict__'):
                        message_dict = message.__dict__.copy()
                        messages[i] = message_dict
                        message = message_dict
                        role = message.get('role')
                else:
                    continue

                # Add cache_control to developer, user, and assistant messages
                if role in ['developer', 'user', 'assistant']:
                    debug_log(f"Configure cache control for {role} message {i}")
                    if isinstance(message, dict):
                        # Add cache_control to content instead of message
                        self._add_cache_control_to_message(message)
                        cache_control_calls += 1

        # Log final message roles after processing
        debug_log("Final messages after role conversion and caching:")
        for i, msg in enumerate(messages):
            if isinstance(msg, dict):
                role = msg.get('role', 'unknown')
            elif hasattr(msg, 'role'):
                role = getattr(msg, 'role', 'unknown')
            else:
                role = 'unknown'
            debug_log(f"  Final message {i}: role='{role}'")

    def _is_retryable_exception(self, error: Exception) -> bool:
        """Check if an exception is retryable.

        Retryable exceptions include rate limits, timeouts, and transient server errors.
        Non-retryable exceptions include authentication errors, invalid requests, etc.
        """
        retryable_types = (
            litellm.RateLimitError,
            litellm.APIError,
            litellm.ServiceUnavailableError,
            litellm.Timeout,
            asyncio.TimeoutError,
            ConnectionError,
        )

        if isinstance(error, GatewayTokenError):
            return error.transient

        if isinstance(error, retryable_types):
            # Check for non-retryable API errors (4xx client errors except 429)
            if isinstance(error, litellm.APIError):
                status_code = getattr(error, 'status_code', None)
                if status_code and 400 <= status_code < 500 and status_code != 429:
                    return False
            return True

        return False

    async def _call_llm_with_retry(self, completion_args: dict) -> dict:  # noqa: C901
        """Execute acompletion with exponential backoff retry.

        Each attempt is wrapped in an OTel 'chat <model>' span (GenAI conventions).
        _log_cost_analysis() is called here so both the cost accumulator and the
        OTel span consume the same extracted token values.

        Args:
            completion_args: Arguments to pass to acompletion

        Returns:
            The response from acompletion

        Raises:
            The last exception if all retries are exhausted
        """
        import time
        last_error = None
        # Avoid eagerly evaluating self.model (which may be a mock attribute in tests)
        model = completion_args["model"] if "model" in completion_args else self.model
        provider_name = _derive_system(model)
        config = get_config()
        gateway = config.gateway_token_provider if config.is_gateway_mode else None
        refreshed = False

        attempt = 0
        while attempt < self._max_retries:
            call_args = completion_args
            token = client = None
            with otel_provider.start_span(f"chat {model}", context=self._otel_context) as llm_span:
                llm_span.set_attribute("gen_ai.system", provider_name)
                llm_span.set_attribute("gen_ai.request.model", model)
                llm_span.set_attribute("gen_ai.operation.name", "chat")
                llm_span.set_attribute("contrast.smartfix.retry_attempt", attempt)
                max_tokens = completion_args.get("max_tokens")
                if max_tokens is not None:
                    llm_span.set_attribute("gen_ai.request.max_tokens", max_tokens)

                t_start = time.monotonic()
                try:
                    if gateway:
                        # get_token does blocking HTTP on refresh; keep it off the event loop.
                        token = await asyncio.to_thread(gateway.get_token)
                        # Per attempt: each agent run has its own event loop, and the CA must not go global.
                        # A passed-in client bypasses litellm's own timeout setup, so carry the call's timeout.
                        client = AsyncHTTPHandler(
                            ssl_verify=config.LLM_GATEWAY_CA_BUNDLE or None,  # None keeps litellm's SSL_VERIFY / ssl_verify
                            timeout=completion_args.get("timeout") or litellm.request_timeout,
                        )
                        call_args = {
                            **completion_args,
                            "api_key": token,
                            "aws_bedrock_runtime_endpoint": config.LLM_GATEWAY_URL,
                            "aws_region_name": config.LLM_GATEWAY_REGION,
                            "client": client,
                        }
                    # Clear any host left by a prior (possibly non-LLM) httpx call so the
                    # server.address read below reflects only this call's endpoint, or None.
                    otel_provider.clear_last_request_host()
                    response = await self.llm_client.acompletion(**call_args)
                    elapsed = time.monotonic() - t_start

                    input_tokens, output_tokens, cache_read, cache_write = self._log_cost_analysis(response)

                    response_model = getattr(response, "model", None) or model
                    llm_span.set_attribute("gen_ai.response.model", response_model)
                    llm_span.set_attribute("gen_ai.usage.input_tokens", input_tokens)
                    llm_span.set_attribute("gen_ai.usage.output_tokens", output_tokens)
                    if cache_read:
                        llm_span.set_attribute("gen_ai.usage.cache_read.input_tokens", cache_read)
                    if cache_write:
                        llm_span.set_attribute("gen_ai.usage.cache_creation.input_tokens", cache_write)

                    # GenAI semantic convention metrics
                    base_attrs = {
                        "gen_ai.operation.name": "chat",
                        "gen_ai.provider.name": provider_name,
                        "gen_ai.request.model": model,
                        "gen_ai.response.model": response_model,
                    }
                    # server.address feeds the datalake server_address column on the
                    # gen_ai.* metrics. Sourced from the httpx instrumentation request hook,
                    # which recorded the actual resolved host of the call we just made (the
                    # same source as the http.client.* metrics). Omit when unknown.
                    server_address = otel_provider.get_last_request_host()
                    if server_address:
                        base_attrs["server.address"] = server_address
                    try:
                        total_input = int(input_tokens or 0) + int(cache_read or 0) + int(cache_write or 0)
                        _get_token_usage_histogram().record(
                            total_input, {**base_attrs, "gen_ai.token.type": "input"}
                        )
                        _get_token_usage_histogram().record(
                            int(output_tokens or 0), {**base_attrs, "gen_ai.token.type": "output"}
                        )
                        _get_operation_duration_histogram().record(elapsed, base_attrs)
                        # SmartFix domain metrics
                        smartfix_metrics.record_llm_duration(elapsed, provider_name, model)
                        smartfix_metrics.record_llm_call_tokens(
                            int(input_tokens or 0), int(output_tokens or 0),
                            int(cache_read or 0), int(cache_write or 0), model
                        )
                    except Exception as metric_err:
                        debug_log(f"Failed to record OTel metrics: {metric_err}")

                    return response

                except Exception as e:
                    elapsed = time.monotonic() - t_start
                    last_error = e
                    llm_span.set_status(StatusCode.ERROR)
                    llm_span.set_attribute("error.type", type(e).__name__)
                    if gateway:
                        _scrub_exception(e, gateway.redact)
                    llm_span.record_exception(e)
                    try:
                        _get_operation_duration_histogram().record(elapsed, {
                            "gen_ai.operation.name": "chat",
                            "gen_ai.provider.name": provider_name,
                            "gen_ai.request.model": model,
                            "error.type": type(e).__name__,
                        })
                    except Exception:
                        pass

                    if gateway and isinstance(e, litellm.AuthenticationError):
                        if refreshed:
                            log(GATEWAY_AUTH_MESSAGE, is_error=True)
                            raise GatewayAuthError(GATEWAY_AUTH_MESSAGE) from None
                        refreshed = True
                        gateway.invalidate(token)
                        debug_log("LLM gateway returned 401, refreshing the token once")
                        continue  # the refresh does not use up a retry

                    if isinstance(e, litellm.APIError) and getattr(e, 'status_code', None) == 402:
                        llm_span.set_attribute("contrast.smartfix.token_balance_exhausted", True)
                        raise TokenBalanceExhaustedError("Token balance exhausted (HTTP 402)") from e

                    if _drop_rejected_temperature(e, completion_args, self._additional_args):
                        log(f"Model {model} rejects temperature, retrying without it")
                        continue  # a parameter fix, not a failed attempt: attempt is not advanced

                    if not self._is_retryable_exception(e):
                        log(f"LLM call failed with non-retryable error: {type(e).__name__}: {e}", is_error=True)
                        raise

                    if attempt < self._max_retries - 1:
                        delay = self._initial_retry_delay * (self._retry_multiplier ** attempt)
                        jitter = delay * random.uniform(0, 0.25)
                        delay += jitter

                        smartfix_metrics.record_llm_retry(model, type(e).__name__)

                        debug_log(
                            f"LLM call failed (attempt {attempt + 1}/{self._max_retries}), retrying: "
                            f"{type(e).__name__}: {e}"
                        )
                        debug_log(f"Waiting {delay:.1f}s before next retry...")

                        await asyncio.sleep(delay)
                    else:
                        log(
                            f"LLM call failed after {self._max_retries} retries: "
                            f"{type(e).__name__}: {e}",
                            is_error=True
                        )
                    attempt += 1
                finally:
                    if client is not None:
                        await client.close()

        raise last_error

    async def generate_content_async(  # noqa: C901
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        """Generates content asynchronously with automatic prompt caching.

        Args:
            llm_request: LlmRequest, the request to send to the LiteLlm model.
            stream: bool = False, whether to do streaming call.

        Yields:
            LlmResponse: The model response.
        """
        debug_log(f"SmartFixLiteLlm.generate_content_async called with stream={stream}")
        self._maybe_append_user_content(llm_request)

        # Get completion inputs
        messages, tools, response_format, generation_params = (
            _get_completion_inputs(llm_request)
        )

        # For Contrast models, ensure we have a system message before role conversion
        if self.model == CONTRAST_CLAUDE_SONNET_4_5:
            debug_log("Pre-processing messages for Contrast model")
            messages = self._ensure_system_message_for_contrast(messages)

        # Apply role conversion and caching
        self._apply_role_conversion_and_caching(messages)

        if "functions" in self._additional_args:
            # LiteLLM does not support both tools and functions together.
            tools = None

        completion_args = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "response_format": response_format,
        }
        completion_args.update(self._additional_args)

        if generation_params:
            completion_args.update(generation_params)

        response = await self._call_llm_with_retry(completion_args)

        # Call the parent method to get the standard LlmResponse
        from google.adk.models.lite_llm import _model_response_to_generate_content_response
        yield _model_response_to_generate_content_response(response)

    def _log_cost_analysis(self, response) -> tuple:
        """Log detailed cost analysis with cache token information.

        Returns:
            Tuple of (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens).
            Returns (0, 0, 0, 0) when usage data is absent.
        """
        usage = response.get("usage", {})
        if not usage:
            return (0, 0, 0, 0)

        # Extract tokens - handle both dict and Usage object cases
        if isinstance(usage, dict):
            input_tokens = usage.get("prompt_tokens", usage.get("input_tokens", 0))
            output_tokens = usage.get("completion_tokens", usage.get("output_tokens", 0))
            total_tokens = usage.get("total_tokens", input_tokens + output_tokens)
            cache_read_tokens = usage.get("cache_read_input_tokens", 0)
            cache_write_tokens = usage.get("cache_creation_input_tokens", 0)
        elif hasattr(usage, '__dict__'):
            # For Usage objects, access properties directly
            input_tokens = getattr(usage, 'prompt_tokens', 0)
            output_tokens = getattr(usage, 'completion_tokens', 0)
            total_tokens = getattr(usage, 'total_tokens', input_tokens + output_tokens)
            cache_read_tokens = getattr(usage, 'cache_read_input_tokens', 0)
            cache_write_tokens = getattr(usage, 'cache_creation_input_tokens', 0)
        else:
            return (0, 0, 0, 0)

        # Log basic usage
        debug_log("Token Usage:")
        debug_log(f"  New Input: {input_tokens}, Output: {output_tokens}")
        debug_log(f"  Cache Read: {cache_read_tokens}, Cache Write: {cache_write_tokens}")
        debug_log(f"  Total: {total_tokens}")

        # Calculate and log costs
        try:
            try:
                model_info = litellm.get_model_info(self.model)
            except Exception:
                # Unpriced model (e.g. a gateway alias): still report tokens, with cost 0, never a guessed price.
                debug_log(f"No LiteLLM price for {self.model}, reporting tokens with cost 0")
                model_info = UNPRICED_MODEL_INFO

            input_cost_per_token = model_info.get("input_cost_per_token", 3e-06)
            output_cost_per_token = model_info.get("output_cost_per_token", 1.5e-05)
            cache_read_cost_per_token = model_info.get("cache_read_input_token_cost", 3e-07)
            cache_write_cost_per_token = model_info.get("cache_creation_input_token_cost", 3.75e-06)

            # Calculate costs - tokens are additive, not overlapping
            new_input_cost = input_tokens * input_cost_per_token
            cache_read_cost = cache_read_tokens * cache_read_cost_per_token
            cache_write_cost = cache_write_tokens * cache_write_cost_per_token

            total_input_cost = new_input_cost + cache_read_cost + cache_write_cost
            output_cost = output_tokens * output_cost_per_token
            total_cost = total_input_cost + output_cost

            debug_log("Cost Analysis:")
            debug_log(
                f"  Input: ${total_input_cost:.6f} (New: ${new_input_cost:.6f}, "
                f"Cache Read: ${cache_read_cost:.6f}, Cache Write: ${cache_write_cost:.6f})"
            )
            debug_log(f"  Output: ${output_cost:.6f}, Total: ${total_cost:.6f}")

            # Add to accumulator
            self.cost_accumulator.add_usage(
                input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                new_input_cost, cache_read_cost, cache_write_cost, output_cost
            )

            # Fire per-call usage callback
            if self._on_usage_event is not None:
                try:
                    self._on_usage_event(
                        model=self.model,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cache_read_tokens=cache_read_tokens,
                        cache_write_tokens=cache_write_tokens,
                        cost_usd=total_cost,
                    )
                except Exception as cb_err:
                    debug_log(f"Usage event callback error: {cb_err}")

            # Show savings only if we have cache read tokens
            if cache_read_tokens > 0:
                # What the cached tokens would have cost at regular price
                cache_savings = cache_read_tokens * (input_cost_per_token - cache_read_cost_per_token)

                # Calculate what total input cost would have been without caching
                total_input_without_cache = total_input_cost + cache_savings
                savings_pct = (cache_savings / total_input_without_cache) * 100
                debug_log(
                    f"  Cache Savings: ${cache_savings:.6f} ({savings_pct:.1f}%) "
                    f"from {cache_read_tokens} cached tokens"
                )
        except Exception as e:
            debug_log(f"Could not calculate costs: {e}")

        return (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)

    def gather_accumulated_stats_dict(self) -> dict:
        """Gather accumulated token usage and cost statistics as dictionary.

        Returns:
            dict: Dictionary containing accumulated statistics
        """
        acc = self.cost_accumulator

        if acc.call_count == 0:
            return {"message": "No accumulated statistics available (no calls made yet)."}

        # Build the statistics as a structured dictionary
        stats = {
            "summary": f"ACCUMULATED STATISTICS ({acc.call_count} calls)",
            "call_count": acc.call_count,
            "token_usage": {
                "total_tokens": acc.total_tokens,
                "new_input_tokens": acc.total_new_input_tokens,
                "output_tokens": acc.total_output_tokens,
                "cache_read_tokens": acc.total_cache_read_tokens,
                "cache_write_tokens": acc.total_cache_write_tokens
            },
            "cost_analysis": {
                "total_cost": f"${acc.total_cost:.6f}",
                "input_cost": f"${acc.total_input_cost:.6f}",
                "output_cost": f"${acc.total_output_cost:.6f}",
                "new_input_cost": f"${acc.total_new_input_cost:.6f}",
                "cache_read_cost": f"${acc.total_cache_read_cost:.6f}",
                "cache_write_cost": f"${acc.total_cache_write_cost:.6f}"
            },
            "averages": {
                "cost_per_call": f"${acc.total_cost / acc.call_count:.6f}",
                "tokens_per_call": round(acc.total_tokens / acc.call_count, 1)
            }
        }

        # Add cache savings if available
        if acc.total_cache_read_tokens > 0:
            savings = acc.cache_savings
            savings_pct = acc.cache_savings_percentage
            stats["cache_savings"] = {
                "total_savings": f"${savings:.6f}",
                "savings_percentage": round(savings_pct, 1),
                "cached_tokens_used": acc.total_cache_read_tokens
            }

        return stats

    def gather_accumulated_stats(self) -> str:
        """Gather accumulated token usage and cost statistics as JSON string.

        Returns:
            str: JSON formatted string containing accumulated statistics
        """
        stats = self.gather_accumulated_stats_dict()
        # Convert to JSON string with proper formatting
        return json.dumps(stats, indent=2)

    def reset_accumulated_stats(self):
        """Reset accumulated statistics to start fresh."""
        self.cost_accumulator.reset()
        debug_log("Accumulated statistics have been reset.")
