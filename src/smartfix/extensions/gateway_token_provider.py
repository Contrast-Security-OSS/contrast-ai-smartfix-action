"""Bearer tokens for an LLM gateway, obtained by exchanging the GitHub Actions OIDC token (RFC 8693).

Standalone on purpose: stdlib and httpx only, no SmartFix imports, so it can be
lifted into another package without dragging the agent along.
"""

import logging
import os
import threading
import time
from collections.abc import Callable

import httpx

logger = logging.getLogger(__name__)

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
DEFAULT_EXPIRES_IN = 300
REDACTED = "[REDACTED]"


class GatewayTokenError(Exception):
    """Token acquisition failed. The message never contains a token or secret.

    transient is True for timeouts, connection errors and 5xx, which a later attempt may get past.
    """

    def __init__(self, message: str, transient: bool = False):
        super().__init__(message)
        self.transient = transient


class GatewayTokenProvider:
    def __init__(
        self,
        token_url: str,
        audience: str,
        params: dict[str, str] | None = None,
        client_secret: str | None = None,
        ca_bundle: str | None = None,
        oidc_request_url: str | None = None,
        oidc_request_token: str | None = None,
        timeout: float = 10.0,
        skew_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
        http: httpx.Client | None = None,
        oidc_http: httpx.Client | None = None,
    ):
        self._token_url = token_url
        self._audience = audience
        self._params = dict(params or {})
        self._client_secret = client_secret
        self._oidc_request_url = oidc_request_url
        self._oidc_request_token = oidc_request_token
        self._skew = skew_seconds
        self._clock = clock
        self._http = http or httpx.Client(verify=ca_bundle or True, timeout=timeout)
        # GitHub's OIDC endpoint is publicly signed: a private-CA-only bundle must not apply to it.
        self._oidc_http = oidc_http or httpx.Client(timeout=timeout)
        self._lock = threading.Lock()
        self._token: str | None = None
        self._refresh_at = 0.0
        self._issued: list[str] = []

    def get_token(self) -> str:
        with self._lock:
            if self._token is None or self._clock() >= self._refresh_at:
                token, expires_in = self._exchange(self._oidc_token())
                self._token = token
                # Short-lived tokens are still reused for half their life.
                self._refresh_at = self._clock() + expires_in - min(self._skew, expires_in // 2)
                self._issued = (self._issued + [token])[-2:]
                logger.info("gateway token acquired, expires in %d s", expires_in)
            return self._token

    def invalidate(self, token: str) -> None:
        with self._lock:
            if self._token == token:
                self._token = None

    def redact(self, text: str) -> str:
        for secret in [*self._issued, self._client_secret]:
            if secret:
                text = text.replace(secret, REDACTED)
        return text

    def _oidc_token(self) -> str:
        url = self._oidc_request_url or os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
        bearer = self._oidc_request_token or os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        if not url or not bearer:
            raise GatewayTokenError(
                "GitHub OIDC token unavailable: ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN not set. "
                "Add 'permissions: id-token: write' to the workflow."
            )
        # Merge, don't replace: the Actions URL already carries its own query.
        oidc_url = httpx.URL(url).copy_merge_params({"audience": self._audience})
        body = self._call(self._oidc_http, "GitHub OIDC token request", "GET", oidc_url, headers={"Authorization": f"bearer {bearer}"})
        value = body.get("value")
        if not isinstance(value, str) or not value:
            raise GatewayTokenError("GitHub OIDC token request failed: response has no 'value'")
        return value

    def _exchange(self, subject_token: str) -> tuple[str, int]:
        data = {
            **self._params,  # first, so params can't override the exchange fields
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": subject_token,
            "subject_token_type": JWT_TOKEN_TYPE,
        }
        auth = (self._params["client_id"], self._client_secret) if self._client_secret else None
        body = self._call(self._http, "token exchange", "POST", self._token_url, data=data, auth=auth)
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise GatewayTokenError("token exchange failed: response has no string 'access_token'")
        expires_in = body.get("expires_in", DEFAULT_EXPIRES_IN)
        try:
            # Some token services send a numeric string; bool is an int subclass, reject it.
            if isinstance(expires_in, bool):
                raise ValueError
            return token, int(float(expires_in))
        except (TypeError, ValueError, OverflowError):
            raise GatewayTokenError("token exchange failed: 'expires_in' is not a number") from None

    def _call(self, http: httpx.Client, step: str, method: str, url: str | httpx.URL, **kwargs) -> dict:
        # One immediate retry on transport errors and 5xx: a refresh happens mid-run, and one STS blip
        # should not fail the remediation. shortcut: no backoff, add one if STS rate limits show up.
        for tries_left in (1, 0):
            try:
                response = http.request(method, url, **kwargs)
            except httpx.HTTPError as e:
                # Type name only: httpx messages can include the request URL and query.
                logger.warning("%s failed: %s", step, type(e).__name__)
                if tries_left:
                    continue
                raise GatewayTokenError(f"{step} failed: {type(e).__name__}", transient=True) from None
            if response.status_code >= 500 and tries_left:
                logger.warning("%s failed: HTTP %d, retrying once", step, response.status_code)
                continue
            break
        if response.status_code != 200:
            logger.warning("%s failed: HTTP %d", step, response.status_code)
            raise GatewayTokenError(f"{step} failed: HTTP {response.status_code}", transient=response.status_code >= 500)
        try:
            body = response.json()
        except ValueError:
            raise GatewayTokenError(f"{step} failed: response is not JSON") from None
        if not isinstance(body, dict):
            raise GatewayTokenError(f"{step} failed: response is not a JSON object")
        return body
