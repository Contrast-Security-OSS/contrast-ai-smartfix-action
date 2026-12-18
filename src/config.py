# -
# #%L
# Contrast AI SmartFix
# %%
# Copyright (C) 2026 Contrast Security, Inc.
# %%
# Contact: support@contrastsecurity.com
# License: Commercial
# NOTICE: This Software and the patented inventions embodied within may only be
# used as part of Contrast Security’s commercial offerings. Even though it is
# made available through public repositories, use of this Software is subject to
# the applicable End User Licensing Agreement found at
# https://www.contrastsecurity.com/enduser-terms-0317a or as otherwise agreed
# between Contrast Security and the End User. The Software may not be reverse
# engineered, modified, repackaged, sold, redistributed or otherwise used in a
# way not consistent with the End User License Agreement.
# #L%
#

import os
import re
import sys
import json
from pathlib import Path
from urllib.parse import urlparse
from typing import TYPE_CHECKING, Optional, Any, Dict, List

from src.smartfix.config.command_validator import validate_command, CommandValidationError
if TYPE_CHECKING:
    from src.smartfix.extensions.gateway_token_provider import GatewayTokenProvider

DEFAULT_GATEWAY_REGION = "us-east-1"
_REGION_PATTERN = r'^[a-z][a-z0-9-]*[a-z0-9]$'


def _log_config_message(message: str, is_error: bool = False, is_warning: bool = False) -> None:
    """A minimal logger for use only within the config module before full logging is set up."""
    # This function should have no dependencies on other project modules
    if is_error or is_warning:
        print(message, file=sys.stderr)
    else:
        print(message)


class ConfigurationError(Exception):
    """Custom exception for configuration errors."""
    pass


class Config:
    """
    A centralized, object-oriented class to manage all configuration settings.
    It reads from environment variables upon instantiation and provides validated
    and typed settings as attributes.
    """

    # Class-level recursion guard: True while build command detection is in progress
    _build_detection_in_progress = False

    def __init__(self, env: Dict[str, str] = os.environ, testing: bool = False) -> None:  # noqa: C901
        self.env = env
        self.testing = testing

        # --- Preset ---
        self.VERSION = "v1.0.18"
        self.USER_AGENT = f"contrast-smart-fix {self.VERSION}"

        # --- Paths (initialized early for use in command detection) ---
        if testing:
            # For tests, default to /tmp if GITHUB_WORKSPACE not set
            self.REPO_ROOT = Path(self._get_env_var("GITHUB_WORKSPACE", required=False, default="/tmp")).resolve()
        else:
            self.REPO_ROOT = Path(self._get_env_var("GITHUB_WORKSPACE", required=True)).resolve()

        self.SCRIPT_DIR = Path(__file__).parent.resolve()

        # --- Core Settings ---
        self.DEBUG_MODE = self._get_bool_env("DEBUG_MODE", default=False)

        # Check for testing flag to make BASE_BRANCH optional in tests
        if testing and "BASE_BRANCH" not in env:
            self.BASE_BRANCH = "main"  # Default for tests
        else:
            self.BASE_BRANCH = self._get_env_var("BASE_BRANCH", required=True)

        self.RUN_TASK = self._get_env_var("RUN_TASK", required=False, default="generate_fix")

        # --- AI Agent Configuration ---
        self.CODING_AGENT = self._get_coding_agent()
        from src.smartfix.shared.coding_agents import CodingAgents
        is_smartfix_coding_agent = self.CODING_AGENT == CodingAgents.SMARTFIX.name

        default_agent_model = ""
        if is_smartfix_coding_agent:
            default_agent_model = "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0"
        self.AGENT_MODEL = self._get_env_var("AGENT_MODEL", required=False, default=default_agent_model)

        # --- Build and Formatting Configuration ---
        is_build_command_required = self.RUN_TASK == "generate_fix" and is_smartfix_coding_agent

        # Make BUILD_COMMAND optional in tests
        if testing and "BUILD_COMMAND" not in env and is_build_command_required:
            self.BUILD_COMMAND = "echo 'Test build command'"
        else:
            self.BUILD_COMMAND = self._get_env_var("BUILD_COMMAND", required=False)

            # Auto-detect if not provided AND required
            # Skip detection entirely when BUILD_COMMAND not needed
            if not self.BUILD_COMMAND and not testing and is_build_command_required:
                # Recursion guard: detection calls get_config() internally
                if not Config._build_detection_in_progress:
                    Config._build_detection_in_progress = True
                    try:
                        self.BUILD_COMMAND = self._auto_detect_build_command()
                    finally:
                        Config._build_detection_in_progress = False
                    # Mark as auto-detected for proper validation
                    self._build_command_source = "ai_detected"
                else:
                    # Recursion detected: detection already in progress
                    _log_config_message(
                        "Build command detection already in progress, skipping",
                        is_warning=True
                    )
                    self.BUILD_COMMAND = None
                    self._build_command_source = "ai_detected"
            else:
                # Command from environment/config (trusted source)
                self._build_command_source = "config"

        # Validate BUILD_COMMAND if present
        if not testing and self.BUILD_COMMAND:
            self._validate_command("BUILD_COMMAND", self.BUILD_COMMAND, source=self._build_command_source)

        self.FORMATTING_COMMAND = self._get_env_var("FORMATTING_COMMAND", required=False)

        # Auto-detect formatting command if not provided AND formatting is needed
        # Only needed for generate_fix task
        is_format_command_needed = self.RUN_TASK == "generate_fix" and is_smartfix_coding_agent
        if not self.FORMATTING_COMMAND and not testing and is_format_command_needed:
            # Recursion guard: skip if we're inside a recursive get_config() call
            if not Config._build_detection_in_progress:
                self.FORMATTING_COMMAND = self._auto_detect_format_command()
                # Mark as auto-detected for proper validation
                self._format_command_source = "ai_detected"
            else:
                # Recursion detected: skip formatting detection
                _log_config_message(
                    "Format command detection skipped (recursion detected)",
                    is_warning=True
                )
                self._format_command_source = "config"
        else:
            # Command from environment/config (trusted source)
            self._format_command_source = "config"

        # Validate FORMATTING_COMMAND if present
        if not testing and self.FORMATTING_COMMAND:
            self._validate_command("FORMATTING_COMMAND", self.FORMATTING_COMMAND, source=self._format_command_source)

        # --- Validated and normalized settings ---
        self.MAX_OPEN_PRS = self._get_validated_int("MAX_OPEN_PRS", default=5, min_val=0)
        self.MAX_EVENTS_PER_AGENT = self._get_validated_int("MAX_EVENTS_PER_AGENT", default=120, min_val=10, max_val=500)

        # --- GitHub Configuration ---
        if testing:
            self.GITHUB_TOKEN = self._get_env_var("GITHUB_TOKEN", required=False, default="mock-token-for-testing")
            self.GITHUB_REPOSITORY = self._get_env_var("GITHUB_REPOSITORY", required=False, default="mock/repo-for-testing")
            self.GITHUB_SERVER_URL = self._get_env_var("GITHUB_SERVER_URL", required=False, default="https://github.com")
        else:
            self.GITHUB_TOKEN = self._get_env_var("GITHUB_TOKEN", required=True)
            self.GITHUB_REPOSITORY = self._get_env_var("GITHUB_REPOSITORY", required=True)
            # GITHUB_SERVER_URL is automatically set by GitHub Actions (e.g., https://github.com or https://mycompany.ghe.com)
            self.GITHUB_SERVER_URL = self._get_env_var("GITHUB_SERVER_URL", required=True, default="https://github.com")
        self.GITHUB_RUN_ID = self._get_env_var("GITHUB_RUN_ID", required=False, default="")

        # --- Contrast API Configuration ---
        if testing:
            self.CONTRAST_HOST = self._get_env_var("CONTRAST_HOST", required=False, default="test-host")
            self.CONTRAST_ORG_ID = self._get_env_var("CONTRAST_ORG_ID", required=False, default="test-org")
            # In testing mode, respect explicit CONTRAST_APP_ID if set; otherwise, derive it from CONTRAST_APP_IDS,
            # and only then fall back to the 'test-app' default when neither is provided.
            self.CONTRAST_APP_ID = self._get_env_var("CONTRAST_APP_ID", required=False, default=None)
            self.CONTRAST_APP_IDS = self._parse_app_ids(self._get_env_var("CONTRAST_APP_IDS", required=False))
            if self.CONTRAST_APP_ID is None:
                if self.CONTRAST_APP_IDS:
                    self.CONTRAST_APP_ID = self.CONTRAST_APP_IDS[0]
                else:
                    self.CONTRAST_APP_ID = "test-app"
            self.CONTRAST_AUTHORIZATION_KEY = self._get_env_var("CONTRAST_AUTHORIZATION_KEY", required=False, default="test-auth")
            self.CONTRAST_API_KEY = self._get_env_var("CONTRAST_API_KEY", required=False, default="test-api")
        else:
            self.CONTRAST_HOST = self._get_env_var("CONTRAST_HOST", required=True)
            self.CONTRAST_ORG_ID = self._get_env_var("CONTRAST_ORG_ID", required=True)
            self.CONTRAST_APP_ID, self.CONTRAST_APP_IDS = self._resolve_app_id()
            self.CONTRAST_AUTHORIZATION_KEY = self._get_env_var("CONTRAST_AUTHORIZATION_KEY", required=True)
            self.CONTRAST_API_KEY = self._get_env_var("CONTRAST_API_KEY", required=True)

        # Only check config values in non-testing mode
        if not testing:
            self._check_contrast_config_values_exist()

        # --- Feature Flags ---
        self.SKIP_WRITING_SECURITY_TEST = self._get_bool_env("SKIP_WRITING_SECURITY_TEST", default=False)
        self.USE_SMARTFIX_INSTRUCTIONS = self._get_bool_env("USE_SMARTFIX_INSTRUCTIONS", default=True)
        self.USE_REPO_AGENT_INSTRUCTIONS = self._get_bool_env("USE_REPO_AGENT_INSTRUCTIONS", default=True)
        self.ENABLE_FULL_TELEMETRY = self._get_bool_env("ENABLE_FULL_TELEMETRY", default=True)
        self.USE_CONTRAST_LLM = self._get_bool_env("USE_CONTRAST_LLM", default=True)
        self.ENABLE_ANTHROPIC_PROMPT_CACHING = self._get_bool_env("ENABLE_ANTHROPIC_PROMPT_CACHING", default=True)

        # --- LLM Retry Configuration ---
        self.LLM_MAX_RETRIES = self._get_validated_int("LLM_MAX_RETRIES", default=7, min_val=1)
        self.LLM_INITIAL_RETRY_DELAY_SECONDS = self._get_validated_int("LLM_INITIAL_RETRY_DELAY_SECONDS", default=1, min_val=1)
        self.LLM_RETRY_MULTIPLIER = self._get_validated_int("LLM_RETRY_MULTIPLIER", default=2, min_val=2)

        # Update agent model for Contrast LLM if no explicit model was set
        if (is_smartfix_coding_agent
                and self.USE_CONTRAST_LLM
                and self._get_env_var("AGENT_MODEL", required=False) is None):
            self.AGENT_MODEL = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"

        # --- LLM Gateway (customer gateway with OIDC token exchange) ---
        self.LLM_GATEWAY_URL: Optional[str] = None
        self.LLM_GATEWAY_REGION: str = DEFAULT_GATEWAY_REGION
        self.LLM_GATEWAY_CA_BUNDLE: Optional[str] = None
        self.gateway_token_provider: Optional["GatewayTokenProvider"] = None
        gateway_url = (self._get_env_var("CONTRAST_CI_LLM_GATEWAY_URL", required=False) or "").strip()
        if gateway_url and self.RUN_TASK == "generate_fix":
            self._configure_gateway(gateway_url)

        # Validate AWS Bedrock configuration if applicable
        self._validate_aws_bedrock_config()

        # --- Vulnerability Configuration ---
        self.VULNERABILITY_SEVERITIES = self._parse_and_validate_severities(
            self._get_env_var("VULNERABILITY_SEVERITIES", required=False, default='["CRITICAL", "HIGH", "MEDIUM"]')
        )

        if not testing:
            self._log_initial_settings()

    def _get_env_var(self, var_name: str, required: bool = True, default: Optional[Any] = None) -> Optional[str]:
        value = self.env.get(var_name)
        if required and not value:
            raise ConfigurationError(f"Error: Required environment variable {var_name} is not set.")
        return value if value else default

    def _get_bool_env(self, var_name: str, default: bool = False) -> bool:
        return self._get_env_var(var_name, required=False, default=str(default)).lower() == "true"

    def _get_validated_int(self, var_name: str, default: int, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
        val_str = self._get_env_var(var_name, required=False, default=str(default))
        try:
            value = int(val_str)
            if min_val is not None and value < min_val:
                _log_config_message(f"{var_name} ({value}) is below minimum ({min_val}). Using {min_val}.", is_warning=True)
                return min_val
            if max_val is not None and value > max_val:
                _log_config_message(f"{var_name} ({value}) is above maximum ({max_val}). Using {max_val}.", is_warning=True)
                return max_val
            return value
        except (ValueError, TypeError):
            _log_config_message(f"Invalid value for {var_name}. Using default: {default}", is_warning=True)
            return default

    def _check_contrast_config_values_exist(self) -> None:
        if not all([self.CONTRAST_HOST, self.CONTRAST_ORG_ID, self.CONTRAST_AUTHORIZATION_KEY, self.CONTRAST_API_KEY]):
            raise ConfigurationError("Error: Missing one or more Contrast API configuration variables (HOST, ORG_ID, AUTH_KEY, API_KEY).")

    def _validate_command(self, var_name: str, command: Optional[str], source: str = "config") -> None:
        """
        Validate a command against the allowlist.

        Args:
            var_name: Name of the config variable (for error messages)
            command: Command string to validate (can be None)
            source: Command source, either "config" (from action.yml, trusted) or
                   "ai_detected" (generated by AI agent, requires validation).
                   Default: "config"

        Raises:
            ConfigurationError: If command fails validation

        Notes:
            - "config" source: Commands from action.yml inputs are trusted (from humans)
              and skip allowlist validation
            - "ai_detected" source: Commands generated by AI agents go through full
              allowlist validation for security
        """
        if not command:
            # Empty or None commands are allowed (handled by required flag in _get_env_var)
            return

        # Skip validation for config-sourced commands (from humans via action.yml)
        if source == "config":
            _log_config_message(
                f"{var_name} from action config (trusted source), skipping allowlist validation"
            )
            return

        # Validate AI-generated commands through allowlist
        try:
            validate_command(var_name, command)
        except CommandValidationError as e:
            # Log the validation failure for debugging
            _log_config_message(
                f"Command validation failed for {var_name}: {str(e)}",
                is_error=True
            )
            # Convert CommandValidationError to ConfigurationError
            raise ConfigurationError(str(e)) from e

    def _auto_detect_build_command(self) -> Optional[str]:
        """
        Auto-detect build command using deterministic detection.

        Uses file-marker-based detection to find a valid build command.
        Returns None if no command can be detected — the Fix agent's
        BuildTool will discover the command at runtime.

        Returns:
            Detected build command or None
        """
        from src.smartfix.config.command_detector import detect_build_command

        try:
            command = detect_build_command(
                repo_root=self.REPO_ROOT,
                project_dir=None,  # NOTE: Will need update when monorepo support is implemented
            )

            if command:
                _log_config_message(
                    f"Auto-detected BUILD_COMMAND: {command}",
                    is_error=False
                )
            else:
                _log_config_message(
                    "Could not auto-detect BUILD_COMMAND (agent will discover at runtime)",
                    is_warning=True
                )

            return command
        except Exception as e:
            _log_config_message(
                f"Build command auto-detection failed: {str(e)}",
                is_error=True
            )
            return None

    def _auto_detect_format_command(self) -> Optional[str]:
        """
        Auto-detect format command using deterministic detection.

        Returns:
            Detected format command or None if detection fails
        """
        from src.smartfix.config.command_detector import detect_format_command

        try:
            detected = detect_format_command(
                repo_root=self.REPO_ROOT,
                project_dir=None  # NOTE: Will need update when monorepo support is implemented
            )

            if detected:
                _log_config_message(
                    f"Auto-detected FORMATTING_COMMAND: {detected}",
                    is_error=False
                )
            else:
                _log_config_message(
                    "Could not auto-detect FORMATTING_COMMAND (optional)",
                    is_error=False
                )

            return detected
        except Exception as e:
            _log_config_message(
                f"Format command auto-detection failed: {str(e)}",
                is_error=False
            )
            return None

    def _get_coding_agent(self) -> str:
        from src.smartfix.shared.coding_agents import CodingAgents
        coding_agent = self._get_env_var("CODING_AGENT", required=False, default="SMARTFIX")
        try:
            # Try to convert string to Enum
            CodingAgents[coding_agent.upper()]
            return coding_agent.upper()
        except (KeyError, ValueError):
            _log_config_message(
                f"Warning: Invalid CODING_AGENT '{coding_agent}'. "
                f"Must be one of {[agent.name for agent in CodingAgents]}. "
                f"Defaulting to '{CodingAgents.SMARTFIX.name}'.",
                is_warning=True
            )
            return CodingAgents.SMARTFIX.name

    def _resolve_app_id(self):
        """
        Resolve the active application ID from contrast_app_id or contrast_app_ids inputs.

        Precedence:
          1. CONTRAST_APP_ID (singular) — takes precedence if set (backward compat); if
             CONTRAST_APP_IDS is also set, a warning is logged and the singular value is used.
          2. CONTRAST_APP_IDS (plural JSON array) — first element used if singular is absent
          3. Neither set — returns (None, []); callers that require app IDs must validate

        Returns:
            Tuple[Optional[str], List[str]]: (resolved_app_id, parsed_app_ids_list)
        """
        singular = self._get_env_var("CONTRAST_APP_ID", required=False)
        plural_raw = self._get_env_var("CONTRAST_APP_IDS", required=False)

        if singular and plural_raw:
            _log_config_message(
                "Warning: Both contrast_app_id and contrast_app_ids are set. "
                "Using contrast_app_id and ignoring contrast_app_ids.",
                is_warning=True
            )
            return singular, [singular]

        if singular:
            return singular, [singular]

        if plural_raw:
            app_ids = self._parse_app_ids(plural_raw)
            return app_ids[0], app_ids

        return None, []

    def _parse_app_ids(self, json_str: Optional[str]) -> List[str]:
        """
        Parse and validate a JSON array of application IDs.

        Args:
            json_str: JSON string representing an array of app IDs, or None

        Returns:
            List[str]: Parsed list of app IDs, or empty list if json_str is None/empty

        Raises:
            ConfigurationError: If json_str is set but invalid or results in an empty list
        """
        if not json_str:
            return []

        try:
            app_ids = json.loads(json_str)
        except json.JSONDecodeError:
            raise ConfigurationError(
                f"Error: contrast_app_ids must be a valid JSON array. "
                f"Got: {json_str!r}"
            )

        if not isinstance(app_ids, list):
            raise ConfigurationError(
                f"Error: contrast_app_ids must be a JSON array, not {type(app_ids).__name__}. "
                f"Example: '[\"app-id-1\", \"app-id-2\"]'"
            )

        if not app_ids:
            raise ConfigurationError(
                "SmartFix could not find a Contrast application ID for this repository. "
                "Make sure this repository is instrumented by the Contrast Agent so that it "
                "has IAST findings in Contrast, then set one of the following inputs in your "
                "SmartFix workflow step:\n"
                "  contrast_app_id: '<your-app-id>'          # single application\n"
                "  contrast_app_ids: '[\"id-1\", \"id-2\"]'      # monorepo with multiple applications"
            )

        cleaned_ids: List[str] = []
        invalid_entries = []
        for index, raw_app_id in enumerate(app_ids):
            app_id_str = str(raw_app_id).strip() if raw_app_id is not None else ""
            if app_id_str:
                cleaned_ids.append(app_id_str)
            else:
                invalid_entries.append((index, raw_app_id))
        if invalid_entries:
            details = ", ".join(
                f"{idx} (value: {repr(value)})" for idx, value in invalid_entries
            )
            raise ConfigurationError(
                f"Error: contrast_app_ids contains invalid entries at positions: {details}."
            )
        return cleaned_ids

    def _parse_and_validate_severities(self, json_str: Optional[str]) -> List[str]:
        default_severities = ["CRITICAL", "HIGH", "MEDIUM"]
        valid_severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NOTE"]
        try:
            if not json_str:
                return default_severities

            severities = json.loads(json_str)

            if not isinstance(severities, list):
                _log_config_message(f"Vulnerability_severities must be a list, got {type(severities)}. Using default.", is_warning=True)
                return default_severities

            validated = [s.upper() for s in severities if s.upper() in valid_severities]

            if not validated:
                _log_config_message(f"No valid severity levels provided. Using default: {default_severities}", is_warning=True)
                return default_severities

            return validated
        except json.JSONDecodeError:
            _log_config_message(f"Error parsing vulnerability_severities JSON: {json_str}. Using default.", is_error=True)
            return default_severities

    @property
    def is_gateway_mode(self) -> bool:
        return self.gateway_token_provider is not None

    def _configure_gateway(self, gateway_url: str) -> None:  # noqa: C901
        """Validate CONTRAST_CI_LLM_* and build the token provider. Errors never echo the values."""
        if self.USE_CONTRAST_LLM:
            raise ConfigurationError("Error: CONTRAST_CI_LLM_GATEWAY_URL requires USE_CONTRAST_LLM=false.")
        # The gateway API must be explicit: plain bedrock/ lets LiteLLM choose Converse or InvokeModel per model.
        # Case-sensitive on purpose: LiteLLM routes bedrock/Converse/... to InvokeModel.
        if not (self.AGENT_MODEL or "").startswith(("bedrock/converse/", "bedrock/invoke/")):
            raise ConfigurationError(
                "Error: CONTRAST_CI_LLM_GATEWAY_URL requires an AGENT_MODEL starting with 'bedrock/converse/' "
                "or 'bedrock/invoke/' (for example bedrock/converse/us.anthropic.claude-sonnet-4-5-20250929-v1:0)."
            )
        if not gateway_url.startswith("https://"):
            raise ConfigurationError("Error: CONTRAST_CI_LLM_GATEWAY_URL must be an https:// URL.")

        auth_error = "Error: CONTRAST_CI_LLM_AUTH "
        raw_auth = self._get_env_var("CONTRAST_CI_LLM_AUTH", required=False)
        if not raw_auth:
            raise ConfigurationError(auth_error + "is required when CONTRAST_CI_LLM_GATEWAY_URL is set.")
        try:
            auth = json.loads(raw_auth)
        except json.JSONDecodeError:
            raise ConfigurationError(auth_error + "is not valid JSON.") from None
        if not isinstance(auth, dict):
            raise ConfigurationError(auth_error + "must be a JSON object.")
        for key in ("token_url", "audience"):
            if not isinstance(auth.get(key), str) or not auth[key].strip():
                raise ConfigurationError(auth_error + f"is missing '{key}'.")
            auth[key] = auth[key].strip()  # pasted values often carry stray whitespace
        if not auth["token_url"].startswith("https://"):
            raise ConfigurationError(auth_error + "'token_url' must be an https:// URL.")
        params = auth.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict) or not all(isinstance(v, str) for v in params.values()):
            raise ConfigurationError(auth_error + "'params' must be an object of string values.")

        client_secret = (self._get_env_var("CONTRAST_CI_LLM_CLIENT_SECRET", required=False) or "").strip() or None
        if client_secret and not params.get("client_id"):
            raise ConfigurationError("Error: CONTRAST_CI_LLM_CLIENT_SECRET requires 'params.client_id' in CONTRAST_CI_LLM_AUTH.")

        ca_bundle = (self._get_env_var("CONTRAST_CI_LLM_CA_BUNDLE", required=False) or "").strip() or None
        if ca_bundle and not os.path.isfile(ca_bundle):
            raise ConfigurationError(f"Error: CONTRAST_CI_LLM_CA_BUNDLE file not found: {ca_bundle}")

        region = (self.env.get("AWS_REGION_NAME") or "").strip() or DEFAULT_GATEWAY_REGION
        if not re.match(_REGION_PATTERN, region):
            raise ConfigurationError(f"Error: Invalid AWS_REGION_NAME format: '{region}'")

        self.LLM_GATEWAY_URL = gateway_url
        self.LLM_GATEWAY_REGION = region
        self.LLM_GATEWAY_CA_BUNDLE = ca_bundle
        # Imported here: the extensions package imports src.config, so a top-level import is circular.
        from src.smartfix.extensions.gateway_token_provider import GatewayTokenProvider

        self.gateway_token_provider = GatewayTokenProvider(
            token_url=auth["token_url"], audience=auth["audience"], params=params,
            client_secret=client_secret, ca_bundle=ca_bundle,
        )

    def _validate_aws_bedrock_config(self) -> None:
        """Validate AWS Bedrock configuration when using Bedrock models.

        This prevents cryptic IDNA encoding errors when AWS region is missing
        or contains invalid characters. Without this validation, users would see:
        'UnicodeError: encoding with 'idna' codec failed (UnicodeError: label empty or too long)'
        which is very difficult to debug.
        """
        # Only validate for generate_fix task; gateway mode has no AWS credentials on the runner
        if self.RUN_TASK != "generate_fix" or self.is_gateway_mode:
            return

        model_lower = self.AGENT_MODEL.lower() if self.AGENT_MODEL else ""

        # Only validate if using Bedrock models (not Contrast LLM)
        if self.USE_CONTRAST_LLM or "bedrock/" not in model_lower:
            return

        # Check that AWS credentials are present when using Bedrock
        # Check for either bearer token OR IAM credentials
        has_bearer_token = bool(self.env.get('AWS_BEARER_TOKEN_BEDROCK', '').strip())
        has_iam_credentials = any(
            key.startswith('AWS_') and key not in ('AWS_BEARER_TOKEN_BEDROCK', 'AWS_REGION_NAME') and self.env.get(key, '').strip()
            for key in self.env.keys()
        )
        has_aws_credentials = has_bearer_token or has_iam_credentials

        if not has_aws_credentials:
            raise ConfigurationError(
                "Error: AWS credentials are required when using Bedrock models.\n"
                "You must set either:\n"
                "  - AWS IAM credentials (such as AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN)\n"
                "  - AWS Other Tokens (AWS_BEARER_TOKEN_BEDROCK)\n"
                f"Current model: {self.AGENT_MODEL}"
            )

        # Check for AWS_REGION_NAME (what LiteLLM expects)
        # action.yml sets this from inputs.aws_region or env.AWS_REGION
        aws_region = self.env.get('AWS_REGION_NAME', '').strip()

        if not aws_region:
            raise ConfigurationError(
                "Error: aws_region is required when using Bedrock models.\n"
                "Set the 'aws_region' input in your workflow (e.g., aws_region: 'us-east-1').\n"
                "This is required for both AWS IAM credentials and AWS Bearer Token authentication."
            )

        # Validate region format - just catch obvious mistakes like quotes or special chars
        # Allow only lowercase letters, numbers, and hyphens (flexible for future regions)
        if not re.match(_REGION_PATTERN, aws_region):
            raise ConfigurationError(
                f"Error: Invalid aws_region format: '{aws_region}'\n"
                "Region should contain only lowercase letters, numbers, and hyphens.\n"
                "Check for quotes, spaces, or uppercase letters in your configuration."
            )

        # Normalize the region value in the environment so LiteLLM gets the trimmed value
        # This fixes cases where whitespace was present in the original input
        if self.env.get('AWS_REGION_NAME', '') != aws_region:
            os.environ['AWS_REGION_NAME'] = aws_region

        # Check for AWS credentials (either bearer token OR IAM credentials)
        has_bearer_token = bool(self.env.get('AWS_BEARER_TOKEN_BEDROCK', '').strip())
        has_access_key = bool(self.env.get('AWS_ACCESS_KEY_ID', '').strip())
        has_secret_key = bool(self.env.get('AWS_SECRET_ACCESS_KEY', '').strip())

        if not has_bearer_token and not (has_access_key and has_secret_key):
            raise ConfigurationError(
                "Error: AWS credentials required for Bedrock models.\n"
                "Provide either:\n"
                "  1. AWS_BEARER_TOKEN_BEDROCK (via aws_bearer_token_bedrock input), OR\n"
                "  2. AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY environment variables"
            )

    def _log_initial_settings(self) -> None:
        if not self.DEBUG_MODE:
            return
        _log_config_message(f"Repository Root: {self.REPO_ROOT}")
        _log_config_message(f"Script Directory: {self.SCRIPT_DIR}")
        _log_config_message(f"Debug Mode: {self.DEBUG_MODE}")
        _log_config_message(f"Base Branch: {self.BASE_BRANCH}")
        _log_config_message(f"Run Task: {self.RUN_TASK}")
        if not self.USE_CONTRAST_LLM:
            _log_config_message(f"Agent Model: {self.AGENT_MODEL}")
        if self.is_gateway_mode:
            _log_config_message(f"LLM Gateway host: {urlparse(self.LLM_GATEWAY_URL).hostname} (region {self.LLM_GATEWAY_REGION})")
        _log_config_message(f"Coding Agent: {self.CODING_AGENT}")
        _log_config_message(f"Skip Writing Security Test: {self.SKIP_WRITING_SECURITY_TEST}")
        _log_config_message(f"Use SmartFix Instructions: {self.USE_SMARTFIX_INSTRUCTIONS}")
        _log_config_message(f"Use Repo Agent Instructions: {self.USE_REPO_AGENT_INSTRUCTIONS}")
        _log_config_message(f"Vulnerability Severities: {self.VULNERABILITY_SEVERITIES}")
        _log_config_message(f"Max Events Per Agent: {self.MAX_EVENTS_PER_AGENT}")
        _log_config_message(f"Enable Full Telemetry: {self.ENABLE_FULL_TELEMETRY}")
        _log_config_message(f"Use Contrast LLM: {self.USE_CONTRAST_LLM}")

# --- Global Singleton Instance ---
# This is the single source of truth for configuration in the application.
# It is instantiated once when the module is imported.


_config_instance: Optional[Config] = None


def get_config(testing: bool = False) -> Config:
    """
    Returns the singleton Config instance, creating it if necessary.
    This function ensures that the Config is instantiated only when first needed,
    which is crucial for testing environments where environment variables are
    patched at runtime.

    Args:
        testing: If True, uses testing defaults for missing environment variables.
                This should only be used in tests.
    """
    global _config_instance
    if _config_instance is None:
        try:
            _config_instance = Config(testing=testing)
        except ConfigurationError as e:
            _log_config_message(str(e), is_error=True)
            sys.exit(1)
        except ImportError as e:
            _log_config_message(f"A module required for configuration could not be imported: {e}", is_error=True)
            sys.exit(1)
    return _config_instance


def reset_config() -> None:
    """For testing purposes only. Resets the config singleton."""
    global _config_instance
    _config_instance = None
    # Also reset the detection flag to allow fresh detection in tests
    Config._build_detection_in_progress = False
