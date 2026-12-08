"""Tests for gateway_token_provider.py (GitHub OIDC -> RFC 8693 token exchange)."""

import ast
import base64
import pathlib
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from src.smartfix.extensions.gateway_token_provider import GatewayTokenError, GatewayTokenProvider

OIDC_URL = "https://oidc.example/token?api-version=2.0"
OIDC_REQUEST_TOKEN = "oidc-request-token-xyz"
OIDC_JWT = "subject.jwt.value"
TOKEN_URL = "https://sts.example/token"
AUDIENCE = "api://acme"
MODULE_PATH = pathlib.Path(__file__).resolve().parent.parent / "src" / "smartfix" / "extensions" / "gateway_token_provider.py"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Endpoints:
    """MockTransport handler serving the OIDC and STS endpoints and recording requests."""

    def __init__(self, exchange_responses=None, oidc_response=None):
        self.oidc_requests = []
        self.exchange_requests = []
        self.oidc_response = oidc_response or httpx.Response(200, json={"value": OIDC_JWT})
        self.exchange_responses = list(exchange_responses or [])
        self.counter = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "oidc.example":
            self.oidc_requests.append(request)
            return self.oidc_response
        self.exchange_requests.append(request)
        self.counter += 1
        if self.exchange_responses:
            return self.exchange_responses.pop(0)
        return httpx.Response(200, json={"access_token": f"bearer-{self.counter}", "expires_in": 300})


def make_provider(endpoints, clock=None, **kwargs):
    defaults = dict(
        token_url=TOKEN_URL,
        audience=AUDIENCE,
        oidc_request_url=OIDC_URL,
        oidc_request_token=OIDC_REQUEST_TOKEN,
        clock=clock or FakeClock(),
        http=httpx.Client(transport=httpx.MockTransport(endpoints)),
        oidc_http=httpx.Client(transport=httpx.MockTransport(endpoints)),
    )
    defaults.update(kwargs)
    if "http" in kwargs and "oidc_http" not in kwargs:
        defaults["oidc_http"] = kwargs["http"]  # one transport serves both endpoints
    return GatewayTokenProvider(**defaults)


def form(request: httpx.Request) -> dict:
    return {k: v[0] for k, v in parse_qs(request.content.decode()).items()}


class TestGatewayTokenProvider(unittest.TestCase):

    def test_exchange_sends_rfc8693_form(self):
        ep = Endpoints()
        provider = make_provider(ep, params={"client_id": "smartfix", "scope": "llm"})

        token = provider.get_token()

        self.assertEqual(token, "bearer-1")
        oidc = ep.oidc_requests[0]
        self.assertEqual(oidc.url.params["audience"], AUDIENCE)
        self.assertEqual(oidc.url.params["api-version"], "2.0")
        self.assertEqual(oidc.headers["authorization"], f"bearer {OIDC_REQUEST_TOKEN}")
        exchange = ep.exchange_requests[0]
        self.assertEqual(str(exchange.url), TOKEN_URL)
        self.assertEqual(form(exchange), {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": OIDC_JWT,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "client_id": "smartfix",
            "scope": "llm",
        })

    def test_params_cannot_override_exchange_fields(self):
        ep = Endpoints()
        provider = make_provider(ep, params={"client_id": "smartfix", "grant_type": "x", "subject_token": "y"})

        provider.get_token()

        sent = form(ep.exchange_requests[0])
        self.assertEqual(sent["grant_type"], "urn:ietf:params:oauth:grant-type:token-exchange")
        self.assertEqual(sent["subject_token"], OIDC_JWT)

    def test_token_cached_until_skew(self):
        ep = Endpoints()
        clock = FakeClock()
        provider = make_provider(ep, clock=clock)

        self.assertEqual(provider.get_token(), "bearer-1")
        clock.now += 239
        self.assertEqual(provider.get_token(), "bearer-1")
        self.assertEqual(len(ep.exchange_requests), 1)
        clock.now += 1
        self.assertEqual(provider.get_token(), "bearer-2")
        self.assertEqual(len(ep.exchange_requests), 2)

    def test_expires_in_missing_defaults_300(self):
        ep = Endpoints(exchange_responses=[httpx.Response(200, json={"access_token": "t1"})])
        clock = FakeClock()
        provider = make_provider(ep, clock=clock)

        provider.get_token()
        clock.now += 239
        provider.get_token()
        self.assertEqual(len(ep.exchange_requests), 1)
        clock.now += 1
        provider.get_token()
        self.assertEqual(len(ep.exchange_requests), 2)

    def test_short_lived_token_reused_for_half_its_life(self):
        ep = Endpoints(exchange_responses=[
            httpx.Response(200, json={"access_token": "t1", "expires_in": 30}),
            httpx.Response(200, json={"access_token": "t2", "expires_in": 30}),
        ])
        clock = FakeClock()
        provider = make_provider(ep, clock=clock)

        self.assertEqual(provider.get_token(), "t1")
        clock.now += 14
        self.assertEqual(provider.get_token(), "t1")
        clock.now += 1
        self.assertEqual(provider.get_token(), "t2")

    def test_invalidate_only_matching_token(self):
        ep = Endpoints()
        provider = make_provider(ep)

        provider.get_token()
        provider.invalidate("some-other-token")
        self.assertEqual(provider.get_token(), "bearer-1")
        provider.invalidate("bearer-1")
        self.assertEqual(provider.get_token(), "bearer-2")

    def test_client_secret_uses_basic_auth(self):
        ep = Endpoints()
        provider = make_provider(ep, params={"client_id": "smartfix"}, client_secret="s3cret")

        provider.get_token()

        exchange = ep.exchange_requests[0]
        expected = base64.b64encode(b"smartfix:s3cret").decode()
        self.assertEqual(exchange.headers["authorization"], f"Basic {expected}")
        self.assertNotIn("s3cret", exchange.content.decode())

    def test_missing_oidc_env_mentions_id_token_permission(self):
        ep = Endpoints()
        with patch.dict("os.environ", {}, clear=True):
            provider = make_provider(ep, oidc_request_url=None, oidc_request_token=None)
            with self.assertRaises(GatewayTokenError) as ctx:
                provider.get_token()
        self.assertIn("id-token: write", str(ctx.exception))

    def test_oidc_env_read_at_call_time(self):
        ep = Endpoints()
        provider = make_provider(ep, oidc_request_url=None, oidc_request_token=None)
        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC_URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": OIDC_REQUEST_TOKEN}
        with patch.dict("os.environ", env):
            self.assertEqual(provider.get_token(), "bearer-1")

    def test_exchange_http_error_raises_without_body_secrets(self):
        body = {"error": "invalid_grant", "echo": OIDC_JWT}
        ep = Endpoints(exchange_responses=[httpx.Response(400, json=body)])
        provider = make_provider(ep)

        with self.assertRaises(GatewayTokenError) as ctx:
            provider.get_token()

        self.assertIn("400", str(ctx.exception))
        self.assertNotIn(OIDC_JWT, str(ctx.exception))

    def test_oidc_http_error_names_step(self):
        ep = Endpoints(oidc_response=httpx.Response(403, text="nope"))
        provider = make_provider(ep)
        with self.assertRaises(GatewayTokenError) as ctx:
            provider.get_token()
        self.assertIn("OIDC", str(ctx.exception))
        self.assertIn("403", str(ctx.exception))

    def test_malformed_responses(self):
        cases = [
            Endpoints(exchange_responses=[httpx.Response(200, text="not json")]),
            Endpoints(exchange_responses=[httpx.Response(200, json={"token_type": "Bearer"})]),
            Endpoints(exchange_responses=[httpx.Response(200, json={"access_token": 42})]),
            Endpoints(exchange_responses=[httpx.Response(200, json=["access_token"])]),
            Endpoints(exchange_responses=[httpx.Response(200, json={"access_token": "t", "expires_in": "soon"})]),
            Endpoints(exchange_responses=[httpx.Response(200, json={"access_token": "t", "expires_in": True})]),
            Endpoints(exchange_responses=[httpx.Response(
                200, text='{"access_token": "t", "expires_in": Infinity}', headers={"content-type": "application/json"})]),
            Endpoints(oidc_response=httpx.Response(200, json={"other": "x"})),
            Endpoints(oidc_response=httpx.Response(200, text="<html>")),
        ]
        for ep in cases:
            with self.subTest(ep=ep):
                with self.assertRaises(GatewayTokenError):
                    make_provider(ep).get_token()

    def test_expires_in_numeric_string_accepted(self):
        ep = Endpoints(exchange_responses=[httpx.Response(200, json={"access_token": "t1", "expires_in": "3599"})])
        clock = FakeClock()
        provider = make_provider(ep, clock=clock)
        provider.get_token()
        clock.now += 3500
        provider.get_token()
        self.assertEqual(len(ep.exchange_requests), 1)

    def test_transient_exchange_error_retried_once(self):
        for transient in (httpx.Response(503), httpx.Response(500)):
            with self.subTest(status=transient.status_code):
                ep = Endpoints(exchange_responses=[transient])
                self.assertEqual(make_provider(ep).get_token(), "bearer-2")
                self.assertEqual(len(ep.exchange_requests), 2)

    def test_timeout_retried_once_then_succeeds(self):
        calls = []

        def flaky(request):
            calls.append(request)
            if len(calls) == 1:
                raise httpx.ConnectTimeout("timed out", request=request)
            return httpx.Response(200, json={"value": OIDC_JWT}) if request.url.host == "oidc.example" \
                else httpx.Response(200, json={"access_token": "t1"})

        provider = make_provider(None, http=httpx.Client(transport=httpx.MockTransport(flaky)))
        self.assertEqual(provider.get_token(), "t1")

    def test_client_error_not_retried(self):
        ep = Endpoints(exchange_responses=[httpx.Response(400, json={"error": "invalid_grant"})])
        with self.assertRaises(GatewayTokenError):
            make_provider(ep).get_token()
        self.assertEqual(len(ep.exchange_requests), 1)

    def test_timeout_raises_gateway_token_error(self):
        def hang(request):
            raise httpx.ReadTimeout("timed out", request=request)

        provider = make_provider(None, http=httpx.Client(transport=httpx.MockTransport(hang)))
        with self.assertRaises(GatewayTokenError) as ctx:
            provider.get_token()
        self.assertNotIn(OIDC_REQUEST_TOKEN, str(ctx.exception))
        self.assertTrue(ctx.exception.transient)

    def test_persistent_5xx_is_transient(self):
        ep = Endpoints(exchange_responses=[httpx.Response(503), httpx.Response(503)])
        with self.assertRaises(GatewayTokenError) as ctx:
            make_provider(ep).get_token()
        self.assertTrue(ctx.exception.transient)

    def test_client_error_and_bad_body_not_transient(self):
        for response in (httpx.Response(400, json={"error": "invalid_grant"}), httpx.Response(200, json={})):
            with self.subTest(status=response.status_code):
                with self.assertRaises(GatewayTokenError) as ctx:
                    make_provider(Endpoints(exchange_responses=[response])).get_token()
                self.assertFalse(ctx.exception.transient)

    def test_redact_replaces_token_and_secret(self):
        ep = Endpoints()
        provider = make_provider(ep, params={"client_id": "smartfix"}, client_secret="s3cret")
        provider.get_token()
        provider.invalidate("bearer-1")
        provider.get_token()

        text = "bearer-1 then bearer-2 with s3cret"
        self.assertEqual(provider.redact(text), "[REDACTED] then [REDACTED] with [REDACTED]")

    def test_redact_without_token_returns_text(self):
        provider = make_provider(Endpoints())
        self.assertEqual(provider.redact("plain"), "plain")

    def test_ca_bundle_only_on_token_service_client(self):
        """The OIDC endpoint is GitHub's, publicly signed: a private-CA-only bundle must not apply to it."""
        with patch("src.smartfix.extensions.gateway_token_provider.httpx.Client") as client_cls:
            GatewayTokenProvider(token_url=TOKEN_URL, audience=AUDIENCE, ca_bundle="/tmp/ca.pem")
        verifies = sorted(str(c.kwargs.get("verify", True)) for c in client_cls.call_args_list)
        self.assertEqual(verifies, ["/tmp/ca.pem", "True"])
        self.assertTrue(all(c.kwargs["timeout"] == 10.0 for c in client_cls.call_args_list))

    def test_oidc_request_uses_oidc_client(self):
        ep = Endpoints()
        sts_only = httpx.MockTransport(lambda r: httpx.Response(500) if r.url.host == "oidc.example" else ep(r))
        provider = make_provider(ep, http=httpx.Client(transport=sts_only),
                                 oidc_http=httpx.Client(transport=httpx.MockTransport(ep)))

        self.assertEqual(provider.get_token(), "bearer-1")
        self.assertEqual(len(ep.oidc_requests), 1)

    def test_no_ca_bundle_uses_default_verification(self):
        with patch("src.smartfix.extensions.gateway_token_provider.httpx.Client") as client_cls:
            GatewayTokenProvider(token_url=TOKEN_URL, audience=AUDIENCE)
        self.assertTrue(all(c.kwargs.get("verify", True) is True for c in client_cls.call_args_list))

    def test_module_has_no_smartfix_imports(self):
        tree = ast.parse(MODULE_PATH.read_text())
        names = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names.append(node.module or "")
        self.assertTrue(names)
        for name in names:
            self.assertFalse(name.startswith(("src", "smartfix")), name)


if __name__ == "__main__":
    unittest.main()
