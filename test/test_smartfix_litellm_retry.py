#!/usr/bin/env python
# -
# #%L
# Contrast AI SmartFix
# %%
# Copyright (C) 2025 Contrast Security, Inc.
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

"""
Unit tests for SmartFixLiteLlm retry functionality.

This module tests the exponential backoff retry mechanism for LLM calls.
"""

import asyncio
import threading
import unittest
from unittest.mock import patch, AsyncMock, Mock

import httpx
import litellm

from src.smartfix.extensions.gateway_token_provider import GatewayTokenError, GatewayTokenProvider
from src.smartfix.extensions.smartfix_litellm import GatewayAuthError, SmartFixLiteLlm
from src.smartfix.shared.exceptions import TokenBalanceExhaustedError


class TestSmartFixLiteLlmRetry(unittest.TestCase):
    """Test cases for LLM retry functionality."""

    def setUp(self):
        """Set up test fixtures."""
        # Create a mock instance with retry config
        self.mock_instance = Mock(spec=SmartFixLiteLlm)
        self.mock_instance._max_retries = 3
        self.mock_instance._initial_retry_delay = 1
        self.mock_instance._retry_multiplier = 2
        self.mock_instance.llm_client = Mock()

    def test_is_retryable_exception_rate_limit(self):
        """Test that RateLimitError is retryable."""
        error = litellm.RateLimitError(
            message="Rate limit exceeded",
            llm_provider="test",
            model="test-model",
            response=httpx.Response(429, request=httpx.Request("POST", "http://test"))
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_retryable_exception_timeout(self):
        """Test that Timeout is retryable."""
        error = litellm.Timeout(
            message="Request timed out",
            llm_provider="test",
            model="test-model"
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_retryable_exception_service_unavailable(self):
        """Test that ServiceUnavailableError is retryable."""
        error = litellm.ServiceUnavailableError(
            message="Service unavailable",
            llm_provider="test",
            model="test-model",
            response=httpx.Response(503, request=httpx.Request("POST", "http://test"))
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_retryable_exception_connection_error(self):
        """Test that ConnectionError is retryable."""
        error = ConnectionError("Connection failed")
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_retryable_exception_asyncio_timeout(self):
        """Test that asyncio.TimeoutError is retryable."""
        error = asyncio.TimeoutError()
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_retryable_exception_api_error_500(self):
        """Test that 5xx API errors are retryable."""
        error = litellm.APIError(
            message="Internal server error",
            llm_provider="test",
            model="test-model",
            status_code=500
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_not_retryable_exception_api_error_400(self):
        """Test that 400 Bad Request is not retryable."""
        error = litellm.APIError(
            message="Bad request",
            llm_provider="test",
            model="test-model",
            status_code=400
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertFalse(result)

    def test_is_not_retryable_exception_api_error_401(self):
        """Test that 401 Unauthorized is not retryable."""
        error = litellm.APIError(
            message="Unauthorized",
            llm_provider="test",
            model="test-model",
            status_code=401
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertFalse(result)

    def test_is_not_retryable_exception_api_error_404(self):
        """Test that 404 Not Found is not retryable."""
        error = litellm.APIError(
            message="Not found",
            llm_provider="test",
            model="test-model",
            status_code=404
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertFalse(result)

    def test_is_retryable_exception_api_error_429(self):
        """Test that 429 Too Many Requests is retryable."""
        error = litellm.APIError(
            message="Too many requests",
            llm_provider="test",
            model="test-model",
            status_code=429
        )
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertTrue(result)

    def test_is_not_retryable_exception_value_error(self):
        """Test that ValueError is not retryable."""
        error = ValueError("Invalid value")
        result = SmartFixLiteLlm._is_retryable_exception(self.mock_instance, error)
        self.assertFalse(result)


class TestSmartFixLiteLlmRetryAsync(unittest.TestCase):
    """Async test cases for LLM retry functionality."""

    def setUp(self):
        """Set up test fixtures."""
        self.mock_instance = Mock(spec=SmartFixLiteLlm)
        self.mock_instance._max_retries = 3
        self.mock_instance._initial_retry_delay = 0  # No delay for tests
        self.mock_instance._retry_multiplier = 2
        self.mock_instance.llm_client = Mock()
        # Use the real _is_retryable_exception method
        self.mock_instance._is_retryable_exception = lambda e: SmartFixLiteLlm._is_retryable_exception(
            self.mock_instance, e
        )
        # _log_cost_analysis is mocked via spec; return a proper 4-tuple so it can be unpacked
        self.mock_instance._log_cost_analysis.return_value = (0, 0, 0, 0)
        # _otel_context is set in __init__; provide None so start_span uses ambient context
        self.mock_instance._otel_context = None
        # _additional_args is set by LiteLlm.__init__ (holds temperature etc.)
        self.mock_instance._additional_args = {}

    def _run_async(self, coro):
        """Helper to run async code in tests."""
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_call_llm_with_retry_success_first_attempt(self):
        """Test successful call on first attempt."""
        expected_response = {"choices": [{"message": {"content": "Hello"}}]}
        self.mock_instance.llm_client.acompletion = AsyncMock(return_value=expected_response)

        async def run_test():
            result = await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )
            return result

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            result = self._run_async(run_test())

        self.assertEqual(result, expected_response)
        self.mock_instance.llm_client.acompletion.assert_called_once()

    def test_call_llm_with_retry_success_after_retries(self):
        """Test successful call after some retries."""
        expected_response = {"choices": [{"message": {"content": "Hello"}}]}
        rate_limit_error = litellm.RateLimitError(
            message="Rate limit",
            llm_provider="test",
            model="test",
            response=httpx.Response(429, request=httpx.Request("POST", "http://test"))
        )

        # Fail twice, then succeed
        self.mock_instance.llm_client.acompletion = AsyncMock(
            side_effect=[rate_limit_error, rate_limit_error, expected_response]
        )

        async def run_test():
            result = await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )
            return result

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with patch('asyncio.sleep', new_callable=AsyncMock):
                result = self._run_async(run_test())

        self.assertEqual(result, expected_response)
        self.assertEqual(self.mock_instance.llm_client.acompletion.call_count, 3)

    def test_call_llm_with_retry_exhausted(self):
        """Test that exception is raised after max retries exhausted."""
        rate_limit_error = litellm.RateLimitError(
            message="Rate limit",
            llm_provider="test",
            model="test",
            response=httpx.Response(429, request=httpx.Request("POST", "http://test"))
        )

        # Fail all attempts
        self.mock_instance.llm_client.acompletion = AsyncMock(
            side_effect=rate_limit_error
        )

        async def run_test():
            await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with patch('asyncio.sleep', new_callable=AsyncMock):
                with self.assertRaises(litellm.RateLimitError):
                    self._run_async(run_test())

        self.assertEqual(self.mock_instance.llm_client.acompletion.call_count, 3)

    def test_call_llm_with_retry_non_retryable_immediate(self):
        """Test that non-retryable exceptions are raised immediately."""
        auth_error = litellm.APIError(
            message="Unauthorized",
            llm_provider="test",
            model="test",
            status_code=401
        )

        self.mock_instance.llm_client.acompletion = AsyncMock(side_effect=auth_error)

        async def run_test():
            await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with self.assertRaises(litellm.APIError):
                self._run_async(run_test())

        # Should only be called once - no retries for non-retryable errors
        self.mock_instance.llm_client.acompletion.assert_called_once()

    def test_call_llm_with_retry_402_raises_token_balance_exhausted(self):
        """HTTP 402 raises TokenBalanceExhaustedError, not APIError, and is not retried."""
        payment_error = litellm.APIError(
            message="Payment Required",
            llm_provider="test",
            model="test",
            status_code=402
        )

        self.mock_instance.llm_client.acompletion = AsyncMock(side_effect=payment_error)

        async def run_test():
            await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with self.assertRaises(TokenBalanceExhaustedError):
                self._run_async(run_test())

        # 402 must not be retried
        self.mock_instance.llm_client.acompletion.assert_called_once()

    def test_call_llm_with_retry_401_does_not_raise_token_balance_exhausted(self):
        """HTTP 401 propagates as APIError, not TokenBalanceExhaustedError."""
        auth_error = litellm.APIError(
            message="Unauthorized",
            llm_provider="test",
            model="test",
            status_code=401
        )

        self.mock_instance.llm_client.acompletion = AsyncMock(side_effect=auth_error)

        async def run_test():
            await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with self.assertRaises(litellm.APIError) as ctx:
                self._run_async(run_test())
            self.assertNotIsInstance(ctx.exception, TokenBalanceExhaustedError)

    def test_call_llm_with_retry_403_does_not_raise_token_balance_exhausted(self):
        """HTTP 403 propagates as APIError, not TokenBalanceExhaustedError."""
        forbidden_error = litellm.APIError(
            message="Forbidden",
            llm_provider="test",
            model="test",
            status_code=403
        )

        self.mock_instance.llm_client.acompletion = AsyncMock(side_effect=forbidden_error)

        async def run_test():
            await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with self.assertRaises(litellm.APIError) as ctx:
                self._run_async(run_test())
            self.assertNotIsInstance(ctx.exception, TokenBalanceExhaustedError)

    def test_call_llm_with_retry_429_retries_not_token_balance(self):
        """HTTP 429 is retried and does not raise TokenBalanceExhaustedError."""
        rate_limit_error = litellm.APIError(
            message="Too Many Requests",
            llm_provider="test",
            model="test",
            status_code=429
        )
        expected_response = {"choices": [{"message": {"content": "ok"}}]}

        # Fail once with 429, then succeed
        self.mock_instance.llm_client.acompletion = AsyncMock(
            side_effect=[rate_limit_error, expected_response]
        )

        async def run_test():
            return await SmartFixLiteLlm._call_llm_with_retry(
                self.mock_instance, {"model": "test"}
            )

        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'):
            with patch('asyncio.sleep', new_callable=AsyncMock):
                result = self._run_async(run_test())

        self.assertEqual(result, expected_response)
        self.assertEqual(self.mock_instance.llm_client.acompletion.call_count, 2)

    def _bad_request(self, message):
        return litellm.BadRequestError(message=message, model="test", llm_provider="bedrock")

    def _run_with_temperature(self, side_effect):
        self.mock_instance._additional_args = {"temperature": 0.2}
        self.mock_instance.llm_client.acompletion = AsyncMock(side_effect=side_effect)
        args = {"model": "test", "temperature": 0.2}
        with patch('src.smartfix.extensions.smartfix_litellm.debug_log'), \
                patch('src.smartfix.extensions.smartfix_litellm.log'), \
                patch('asyncio.sleep', new_callable=AsyncMock):
            return self._run_async(SmartFixLiteLlm._call_llm_with_retry(self.mock_instance, args))

    def test_rejected_temperature_retried_without_it(self):
        """A model that rejects temperature gets one retry without it, and later calls omit it too."""
        expected_response = {"choices": [{"message": {"content": "ok"}}]}
        rejected = self._bad_request(
            'BedrockException - {"message":"The model returned the following errors: '
            '`temperature` is deprecated for this model."}'
        )

        result = self._run_with_temperature([rejected, expected_response])

        self.assertEqual(result, expected_response)
        calls = self.mock_instance.llm_client.acompletion.call_args_list
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].kwargs["temperature"], 0.2)
        self.assertNotIn("temperature", calls[1].kwargs)
        self.assertNotIn("temperature", self.mock_instance._additional_args)

    def test_other_bad_request_not_retried(self):
        """A 400 that is not about temperature still fails at once, with temperature kept."""
        other = self._bad_request("prompt is too long")

        with self.assertRaises(litellm.BadRequestError):
            self._run_with_temperature([other])

        self.mock_instance.llm_client.acompletion.assert_called_once()
        self.assertEqual(self.mock_instance._additional_args, {"temperature": 0.2})

    def test_temperature_retry_does_not_spend_an_attempt(self):
        """With a single allowed attempt, the temperature-free retry still runs."""
        self.mock_instance._max_retries = 1
        expected_response = {"choices": [{"message": {"content": "ok"}}]}
        rejected = self._bad_request("`temperature` is deprecated for this model.")

        result = self._run_with_temperature([rejected, expected_response])

        self.assertEqual(result, expected_response)
        self.assertEqual(self.mock_instance.llm_client.acompletion.call_count, 2)

    def test_error_after_temperature_drop_raises(self):
        """If the call still fails after dropping temperature, the error surfaces instead of looping."""
        rejected = self._bad_request("`temperature` is deprecated for this model.")
        other = self._bad_request("prompt is too long")

        with self.assertRaises(litellm.BadRequestError):
            self._run_with_temperature([rejected, other])

        self.assertEqual(self.mock_instance.llm_client.acompletion.call_count, 2)


class TestLitellm402ExceptionShape(unittest.TestCase):
    """Contract tests locking in the shape of litellm's 402 exception.

    Our 402 detection reads e.status_code directly (mirroring _is_retryable_exception).
    litellm's exception_mapping_utils.py:588-597 confirms 402 hits the else branch
    and raises APIError(status_code=...) with the code on the instance, not on
    e.response. These tests break loudly if that changes in a future litellm version.
    """

    def test_litellm_api_error_402_status_code_on_instance(self):
        """litellm.APIError exposes status_code directly on the instance."""
        e = litellm.APIError(
            status_code=402,
            message="Payment Required",
            llm_provider="test",
            model="test",
        )
        self.assertEqual(e.status_code, 402)
        self.assertEqual(getattr(e, 'status_code', None), 402)

    def test_402_detection_requires_status_code_on_instance_not_response(self):
        """Detection does not fire when status_code is only on e.response, not the instance.

        Documents the detection boundary: if litellm ever moves the code to
        e.response.status_code, our check would miss it and this test would need
        updating alongside the detection logic.
        """
        e = litellm.APIError(
            status_code=200,
            message="ok",
            llm_provider="test",
            model="test",
        )
        e.status_code = None
        self.assertIsNone(getattr(e, 'status_code', None))
        self.assertFalse(
            isinstance(e, litellm.APIError) and getattr(e, 'status_code', None) == 402
        )


class TestSmartFixLiteLlmRetryConfig(unittest.TestCase):
    """Test cases for retry configuration loading."""

    def setUp(self):
        """Reset config singleton before each test."""
        from src.config import reset_config
        reset_config()

    def tearDown(self):
        """Reset config singleton after each test."""
        from src.config import reset_config
        reset_config()

    def test_retry_config_defaults(self):
        """Test that retry configuration has sensible defaults."""
        from src.config import get_config
        config = get_config(testing=True)

        # Verify config attributes exist and have the expected defaults
        self.assertEqual(config.LLM_MAX_RETRIES, 7)
        self.assertEqual(config.LLM_INITIAL_RETRY_DELAY_SECONDS, 1)
        self.assertEqual(config.LLM_RETRY_MULTIPLIER, 2)

    def test_retry_config_from_env_vars(self):
        """Test that retry configuration reads from environment variables."""
        import os
        from src.config import Config

        # Set custom env vars
        custom_env = os.environ.copy()
        custom_env['LLM_MAX_RETRIES'] = '10'
        custom_env['LLM_INITIAL_RETRY_DELAY_SECONDS'] = '5'
        custom_env['LLM_RETRY_MULTIPLIER'] = '3'

        # Create config with custom env
        config = Config(env=custom_env, testing=True)

        # Verify env vars were used
        self.assertEqual(config.LLM_MAX_RETRIES, 10)
        self.assertEqual(config.LLM_INITIAL_RETRY_DELAY_SECONDS, 5)
        self.assertEqual(config.LLM_RETRY_MULTIPLIER, 3)

    def test_retry_config_validation_min_values(self):
        """Test that retry configuration respects minimum value constraints."""
        import os
        from src.config import Config

        # Set values below minimums
        custom_env = os.environ.copy()
        custom_env['LLM_MAX_RETRIES'] = '0'  # min is 1
        custom_env['LLM_INITIAL_RETRY_DELAY_SECONDS'] = '0'  # min is 1
        custom_env['LLM_RETRY_MULTIPLIER'] = '1'  # min is 2

        # Create config with custom env
        config = Config(env=custom_env, testing=True)

        # Verify minimums were enforced
        self.assertEqual(config.LLM_MAX_RETRIES, 1)
        self.assertEqual(config.LLM_INITIAL_RETRY_DELAY_SECONDS, 1)
        self.assertEqual(config.LLM_RETRY_MULTIPLIER, 2)


TOKEN_1 = "gw-token-one"
TOKEN_2 = "gw-token-two"
GATEWAY_URL = "https://gateway.example"
CA_PATH = "/tmp/gateway-ca.pem"


def _auth_error(text="Unauthorized"):
    return litellm.AuthenticationError(message=text, llm_provider="bedrock", model="m")


def _gateway_config(ca_bundle=CA_PATH, tokens=(TOKEN_1, TOKEN_2)):
    provider = Mock(spec=GatewayTokenProvider)
    provider.get_token.side_effect = list(tokens)

    def redact(text):
        for t in (TOKEN_1, TOKEN_2):
            text = text.replace(t, "[REDACTED]")
        return text

    provider.redact.side_effect = redact
    config = Mock()
    config.is_gateway_mode = True
    config.gateway_token_provider = provider
    config.LLM_GATEWAY_URL = GATEWAY_URL
    config.LLM_GATEWAY_REGION = "us-east-1"
    config.LLM_GATEWAY_CA_BUNDLE = ca_bundle
    return config


class TestGatewayMode(unittest.TestCase):
    """Gateway mode: per-attempt bearer injection, refresh once on 401, redaction."""

    def setUp(self):
        self.instance = Mock(spec=SmartFixLiteLlm)
        self.instance._additional_args = {}
        self.instance._max_retries = 3
        self.instance._initial_retry_delay = 0
        self.instance._retry_multiplier = 2
        self.instance.llm_client = Mock()
        self.instance._is_retryable_exception = lambda e: SmartFixLiteLlm._is_retryable_exception(self.instance, e)
        self.instance._log_cost_analysis.return_value = (0, 0, 0, 0)
        self.instance._otel_context = None
        self.handler_patch = patch("src.smartfix.extensions.smartfix_litellm.AsyncHTTPHandler")
        self.handler_cls = self.handler_patch.start()
        self.handler_cls.return_value.close = AsyncMock()
        self.addCleanup(self.handler_patch.stop)

    def _run(self, config, side_effect, args=None):
        self.instance.llm_client.acompletion = AsyncMock(side_effect=side_effect)
        args = args if args is not None else {"model": "bedrock/converse/m", "messages": []}
        with patch("src.smartfix.extensions.smartfix_litellm.get_config", return_value=config), \
                patch("src.smartfix.extensions.smartfix_litellm.debug_log"), \
                patch("asyncio.sleep", new_callable=AsyncMock) as sleep:
            self.sleep = sleep
            return asyncio.new_event_loop().run_until_complete(
                SmartFixLiteLlm._call_llm_with_retry(self.instance, args))

    def test_gateway_injects_args_per_attempt(self):
        args = {"model": "bedrock/converse/m", "messages": []}
        self._run(_gateway_config(), [{"ok": True}], args=args)

        kwargs = self.instance.llm_client.acompletion.call_args.kwargs
        self.assertEqual(kwargs["api_key"], TOKEN_1)
        self.assertEqual(kwargs["aws_bedrock_runtime_endpoint"], GATEWAY_URL)
        self.assertEqual(kwargs["aws_region_name"], "us-east-1")
        self.assertIs(kwargs["client"], self.handler_cls.return_value)
        self.assertEqual(args, {"model": "bedrock/converse/m", "messages": []})

    def test_gateway_usage_callback_omits_bearer(self):
        self.instance.model = "bedrock/converse/m"
        self.instance.cost_accumulator = Mock()
        self.instance._on_usage_event = Mock()
        self.instance._log_cost_analysis = lambda r: SmartFixLiteLlm._log_cost_analysis(self.instance, r)
        self._run(_gateway_config(), [{"usage": {"prompt_tokens": 10, "completion_tokens": 5}}])

        self.assertEqual(self.instance.llm_client.acompletion.call_args.kwargs["api_key"], TOKEN_1)
        self.instance._on_usage_event.assert_called_once()
        self.assertNotIn(TOKEN_1, repr(self.instance._on_usage_event.call_args))

    def test_gateway_client_uses_ca_bundle(self):
        self._run(_gateway_config(), [{"ok": True}])
        self.handler_cls.assert_called_once_with(ssl_verify=CA_PATH, timeout=litellm.request_timeout)
        self.handler_cls.return_value.close.assert_awaited_once()

    def test_gateway_client_default_verification_without_ca(self):
        self._run(_gateway_config(ca_bundle=None), [{"ok": True}])
        # None, not True: litellm then still honors SSL_VERIFY and litellm.ssl_verify.
        self.handler_cls.assert_called_once_with(ssl_verify=None, timeout=litellm.request_timeout)

    def test_gateway_retries_without_rejected_temperature(self):
        self.instance._additional_args = {"temperature": 0.2}
        rejected = litellm.BadRequestError(
            message="`temperature` is deprecated for this model.", llm_provider="bedrock", model="m")
        args = {"model": "bedrock/converse/m", "messages": [], "temperature": 0.2}

        self._run(_gateway_config(), [rejected, {"ok": True}], args=args)

        first, second = self.instance.llm_client.acompletion.call_args_list
        self.assertEqual(first.kwargs["temperature"], 0.2)
        self.assertNotIn("temperature", second.kwargs)
        self.assertEqual(second.kwargs["api_key"], TOKEN_2)
        self.assertEqual(second.kwargs["aws_bedrock_runtime_endpoint"], GATEWAY_URL)

    def test_gateway_token_fetched_off_event_loop(self):
        config = _gateway_config()
        threads = []

        def get_token():
            threads.append(threading.current_thread())
            return TOKEN_1

        config.gateway_token_provider.get_token.side_effect = get_token
        self._run(config, [{"ok": True}])
        self.assertIsNot(threads[0], threading.main_thread())

    def test_gateway_client_keeps_call_timeout(self):
        """A passed-in client bypasses litellm's own timeout setup, so the handler must carry it."""
        self._run(_gateway_config(), [{"ok": True}], args={"model": "bedrock/converse/m", "messages": [], "timeout": 42})
        self.handler_cls.assert_called_once_with(ssl_verify=CA_PATH, timeout=42)

    def test_gateway_client_closed_after_failed_attempt(self):
        with self.assertRaises(litellm.BadRequestError):
            self._run(_gateway_config(), [litellm.BadRequestError(message="bad", llm_provider="bedrock", model="m")])
        self.handler_cls.return_value.close.assert_awaited_once()

    def test_gateway_401_refreshes_once_then_succeeds(self):
        config = _gateway_config()
        result = self._run(config, [_auth_error(), {"ok": True}])

        self.assertEqual(result, {"ok": True})
        config.gateway_token_provider.invalidate.assert_called_once_with(TOKEN_1)
        calls = self.instance.llm_client.acompletion.call_args_list
        self.assertEqual([c.kwargs["api_key"] for c in calls], [TOKEN_1, TOKEN_2])
        self.sleep.assert_not_awaited()

    def test_gateway_401_refresh_works_with_single_retry_budget(self):
        self.instance._max_retries = 1
        result = self._run(_gateway_config(), [_auth_error(), {"ok": True}])
        self.assertEqual(result, {"ok": True})

    def test_gateway_persistent_401_raises_gateway_auth_error(self):
        with self.assertRaises(GatewayAuthError) as ctx:
            self._run(_gateway_config(), [_auth_error(), _auth_error()])

        self.assertIn("HTTP 401", str(ctx.exception))
        self.assertIn("CONTRAST_CI_LLM_AUTH", str(ctx.exception))
        self.assertEqual(self.instance.llm_client.acompletion.await_count, 2)
        self.sleep.assert_not_awaited()

    def test_gateway_403_not_refreshed(self):
        config = _gateway_config()
        # What litellm 1.81.10 raises for a gateway 403 on bedrock/converse (probed in WP2).
        forbidden = litellm.APIConnectionError(message="BedrockException - forbidden", llm_provider="bedrock", model="m")
        with self.assertRaises(litellm.APIConnectionError):
            self._run(config, [forbidden])
        config.gateway_token_provider.invalidate.assert_not_called()
        self.assertEqual(self.instance.llm_client.acompletion.await_count, 1)

    def test_gateway_token_error_not_retried(self):
        config = _gateway_config()
        config.gateway_token_provider.get_token.side_effect = GatewayTokenError("token exchange failed: HTTP 400")
        with self.assertRaises(GatewayTokenError):
            self._run(config, [{"ok": True}])
        self.assertEqual(config.gateway_token_provider.get_token.call_count, 1)
        self.instance.llm_client.acompletion.assert_not_awaited()

    def test_gateway_transient_token_error_retried_with_backoff(self):
        config = _gateway_config()
        config.gateway_token_provider.get_token.side_effect = [
            GatewayTokenError("token exchange failed: ReadTimeout", transient=True), TOKEN_1]
        self._run(config, [{"ok": True}])
        self.assertEqual(config.gateway_token_provider.get_token.call_count, 2)
        self.sleep.assert_awaited_once()
        self.assertEqual(self.instance.llm_client.acompletion.call_args.kwargs["api_key"], TOKEN_1)

    def test_gateway_error_messages_redacted(self):
        error = litellm.BadRequestError(message=f"echo Bearer {TOKEN_1}", llm_provider="bedrock", model="m")
        with patch("src.smartfix.extensions.smartfix_litellm.log") as log_mock:
            with self.assertRaises(litellm.BadRequestError) as ctx:
                self._run(_gateway_config(), [error])

        logged = " ".join(str(c.args[0]) for c in log_mock.call_args_list)
        self.assertIn("[REDACTED]", logged)
        self.assertNotIn(TOKEN_1, logged)
        self.assertNotIn(TOKEN_1, str(ctx.exception))

    def test_gateway_retry_debug_log_redacted(self):
        error = litellm.RateLimitError(
            message=f"slow down {TOKEN_1}", llm_provider="bedrock", model="m",
            response=httpx.Response(429, request=httpx.Request("POST", GATEWAY_URL)))
        config = _gateway_config(tokens=(TOKEN_1, TOKEN_1))
        self.instance.llm_client.acompletion = AsyncMock(side_effect=[error, {"ok": True}])
        with patch("src.smartfix.extensions.smartfix_litellm.get_config", return_value=config), \
                patch("src.smartfix.extensions.smartfix_litellm.debug_log") as debug_mock, \
                patch("asyncio.sleep", new_callable=AsyncMock):
            asyncio.new_event_loop().run_until_complete(
                SmartFixLiteLlm._call_llm_with_retry(self.instance, {"model": "bedrock/converse/m"}))
        logged = " ".join(str(c.args[0]) for c in debug_mock.call_args_list)
        self.assertNotIn(TOKEN_1, logged)

    def test_non_gateway_args_unchanged(self):
        config = Mock()
        config.is_gateway_mode = False
        args = {"model": "bedrock/m", "messages": []}
        self._run(config, [{"ok": True}], args=args)
        self.assertEqual(self.instance.llm_client.acompletion.call_args.kwargs, args)
        self.handler_cls.assert_not_called()


if __name__ == '__main__':
    unittest.main()
