"""Tests for LLM gateway mode configuration (CONTRAST_CI_LLM_* variables)."""

import json
import ast
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from src.config import Config, ConfigurationError, reset_config

AUTH = {"token_url": "https://sts.example/token", "audience": "api://acme", "params": {"client_id": "smartfix"}}
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
MODEL = "bedrock/converse/us.anthropic.claude-sonnet-4-5-20250929-v1:0"


class TestGatewayConfig(unittest.TestCase):

    def setUp(self):
        reset_config()

    def tearDown(self):
        reset_config()

    def _env(self, **overrides):
        env = {
            'GITHUB_WORKSPACE': '/tmp',
            'BUILD_COMMAND': 'echo "Mock build"',
            'GITHUB_TOKEN': 'mock-token',
            'GITHUB_REPOSITORY': 'mock/repo',
            'GITHUB_SERVER_URL': 'https://github.com',
            'BASE_BRANCH': 'main',
            'CONTRAST_HOST': 'test.contrastsecurity.com',
            'CONTRAST_ORG_ID': 'test-org-id',
            'CONTRAST_APP_ID': 'test-app-id',
            'CONTRAST_AUTHORIZATION_KEY': 'test-auth-key',
            'CONTRAST_API_KEY': 'test-api-key',
            'USE_CONTRAST_LLM': 'false',
            'AGENT_MODEL': MODEL,
            'CONTRAST_CI_LLM_GATEWAY_URL': 'https://gateway.example',
            'CONTRAST_CI_LLM_AUTH': json.dumps(AUTH),
        }
        env.update(overrides)
        return {k: v for k, v in env.items() if v is not None}

    def _config(self, **overrides):
        env = self._env(**overrides)
        with patch.dict(os.environ, env, clear=True):
            return Config(env=env, testing=False)

    def _error(self, **overrides) -> str:
        with self.assertRaises(ConfigurationError) as ctx:
            self._config(**overrides)
        return str(ctx.exception)

    @patch('src.smartfix.extensions.gateway_token_provider.GatewayTokenProvider')
    def test_gateway_mode_builds_provider(self, provider_cls):
        with tempfile.NamedTemporaryFile(suffix='.pem') as ca:
            config = self._config(CONTRAST_CI_LLM_CLIENT_SECRET='s3cret', CONTRAST_CI_LLM_CA_BUNDLE=ca.name)

            self.assertTrue(config.is_gateway_mode)
            self.assertEqual(config.LLM_GATEWAY_URL, 'https://gateway.example')
            self.assertEqual(config.LLM_GATEWAY_REGION, 'us-east-1')
            self.assertEqual(config.LLM_GATEWAY_CA_BUNDLE, ca.name)
            self.assertIs(config.gateway_token_provider, provider_cls.return_value)
            provider_cls.assert_called_once_with(
                token_url='https://sts.example/token', audience='api://acme', params={'client_id': 'smartfix'},
                client_secret='s3cret', ca_bundle=ca.name,
            )

    @patch('src.smartfix.extensions.gateway_token_provider.GatewayTokenProvider')
    def test_gateway_values_trimmed(self, provider_cls):
        padded = {"token_url": " https://sts.example/token\n", "audience": " api://acme ", "params": {"client_id": "smartfix"}}
        with tempfile.NamedTemporaryFile(suffix='.pem') as ca:
            config = self._config(
                CONTRAST_CI_LLM_GATEWAY_URL=' https://gateway.example\n',
                CONTRAST_CI_LLM_AUTH=json.dumps(padded),
                CONTRAST_CI_LLM_CLIENT_SECRET='s3cret\n',
                CONTRAST_CI_LLM_CA_BUNDLE=f' {ca.name} ',
            )

            self.assertEqual(config.LLM_GATEWAY_URL, 'https://gateway.example')
            self.assertEqual(config.LLM_GATEWAY_CA_BUNDLE, ca.name)
            provider_cls.assert_called_once_with(
                token_url='https://sts.example/token', audience='api://acme', params={'client_id': 'smartfix'},
                client_secret='s3cret', ca_bundle=ca.name,
            )

    def test_gateway_region_from_aws_region_name(self):
        self.assertEqual(self._config(AWS_REGION_NAME='eu-west-1').LLM_GATEWAY_REGION, 'eu-west-1')

    def test_gateway_region_invalid_rejected(self):
        self.assertIn('AWS_REGION_NAME', self._error(AWS_REGION_NAME='"us-east-1"'))

    def test_auth_json_invalid(self):
        message = self._error(CONTRAST_CI_LLM_AUTH='{not json secret-ish')
        self.assertIn('CONTRAST_CI_LLM_AUTH', message)
        self.assertNotIn('secret-ish', message)

    def test_auth_missing_token_url(self):
        auth = {"audience": "api://acme", "extra": "raw-marker"}
        message = self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth))
        self.assertIn('CONTRAST_CI_LLM_AUTH', message)
        self.assertIn('token_url', message)
        self.assertNotIn('raw-marker', message)

    def test_auth_missing_audience(self):
        message = self._error(CONTRAST_CI_LLM_AUTH=json.dumps({"token_url": "https://sts.example/token"}))
        self.assertIn('audience', message)

    def test_auth_missing(self):
        self.assertIn('CONTRAST_CI_LLM_AUTH', self._error(CONTRAST_CI_LLM_AUTH=None))

    def test_auth_not_object(self):
        self.assertIn('CONTRAST_CI_LLM_AUTH', self._error(CONTRAST_CI_LLM_AUTH='["a"]'))

    def test_auth_params_not_object(self):
        auth = dict(AUTH, params=["client_id"])
        message = self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth))
        self.assertIn('params', message)

    def test_auth_params_values_must_be_strings(self):
        auth = dict(AUTH, params={"client_id": 7})
        self.assertIn('params', self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth)))

    def test_auth_params_false_rejected(self):
        auth = dict(AUTH, params=False)
        self.assertIn('params', self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth)))

    def test_gateway_region_blank_uses_default(self):
        self.assertEqual(self._config(AWS_REGION_NAME='  ').LLM_GATEWAY_REGION, 'us-east-1')

    def test_http_urls_rejected(self):
        self.assertIn('CONTRAST_CI_LLM_GATEWAY_URL', self._error(CONTRAST_CI_LLM_GATEWAY_URL='http://gateway.example'))
        auth = dict(AUTH, token_url='http://sts.example/token')
        self.assertIn('token_url', self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth)))

    def test_gateway_with_contrast_llm_rejected(self):
        self.assertIn('USE_CONTRAST_LLM', self._error(USE_CONTRAST_LLM='true'))

    def test_gateway_invoke_model_accepted(self):
        config = self._config(AGENT_MODEL='bedrock/invoke/us.anthropic.claude-sonnet-4-5-20250929-v1:0')
        self.assertTrue(config.is_gateway_mode)

    def test_gateway_model_without_explicit_api_rejected(self):
        for model in ('anthropic/claude-sonnet-4-5',
                      'bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0',
                      'Bedrock/Converse/us.anthropic.claude-sonnet-4-5-20250929-v1:0',
                      'bedrock/Converse/us.anthropic.claude-sonnet-4-5-20250929-v1:0',
                      'bedrock/Invoke/us.anthropic.claude-sonnet-4-5-20250929-v1:0'):
            with self.subTest(model=model):
                error = self._error(AGENT_MODEL=model)
                self.assertIn("'bedrock/converse/'", error)
                self.assertIn("'bedrock/invoke/'", error)

    def test_secret_without_client_id_rejected(self):
        auth = {"token_url": "https://sts.example/token", "audience": "api://acme"}
        message = self._error(CONTRAST_CI_LLM_AUTH=json.dumps(auth), CONTRAST_CI_LLM_CLIENT_SECRET='s3cret')
        self.assertIn('client_id', message)
        self.assertNotIn('s3cret', message)

    def test_ca_bundle_missing_file_rejected(self):
        self.assertIn('CONTRAST_CI_LLM_CA_BUNDLE', self._error(CONTRAST_CI_LLM_CA_BUNDLE='/nonexistent/ca.pem'))

    def test_gateway_skips_aws_bedrock_validation(self):
        config = self._config()
        self.assertTrue(config.is_gateway_mode)

    def test_gateway_ignored_outside_generate_fix(self):
        config = self._config(RUN_TASK='merge', CONTRAST_CI_LLM_AUTH='not json')
        self.assertFalse(config.is_gateway_mode)
        self.assertIsNone(config.gateway_token_provider)

    def test_native_bedrock_unchanged(self):
        native = dict(CONTRAST_CI_LLM_GATEWAY_URL=None, CONTRAST_CI_LLM_AUTH=None)
        bearer = self._config(**native, AWS_BEARER_TOKEN_BEDROCK='key', AWS_REGION_NAME='us-east-1')
        self.assertFalse(bearer.is_gateway_mode)
        self.assertIsNone(bearer.gateway_token_provider)
        iam = self._config(**native, AWS_ACCESS_KEY_ID='a', AWS_SECRET_ACCESS_KEY='b', AWS_REGION_NAME='us-east-1')
        self.assertFalse(iam.is_gateway_mode)
        message = self._error(**native)
        self.assertIn('AWS credentials', message)

    def test_config_does_not_import_extensions_at_module_level(self):
        # The extensions package imports src.config, so a top-level import back is circular.
        tree = ast.parse((REPO_ROOT / "src" / "config.py").read_text())
        top_level = [n.module for n in tree.body if isinstance(n, ast.ImportFrom)]
        self.assertFalse([m for m in top_level if m and m.startswith("src.smartfix.extensions")])


if __name__ == '__main__':
    unittest.main()
