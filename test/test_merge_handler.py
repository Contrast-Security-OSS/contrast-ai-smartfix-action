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

import sys
import unittest
from unittest.mock import patch, mock_open, Mock
import os
import json

# Add project root to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Define test environment variables used throughout the test file
TEST_ENV_VARS = {
    'GITHUB_REPOSITORY': 'mock/repo',
    'GITHUB_TOKEN': 'mock-token',
    'BASE_BRANCH': 'main',
    'CONTRAST_HOST': 'test.contrastsecurity.com',
    'CONTRAST_ORG_ID': 'test-org-id',
    'CONTRAST_APP_ID': 'test-app-id',
    'CONTRAST_AUTHORIZATION_KEY': 'test-auth-key',
    'CONTRAST_API_KEY': 'test-api-key',
    'GITHUB_WORKSPACE': '/tmp',
    'RUN_TASK': 'merge',
    'BUILD_COMMAND': 'echo "Test build command"',
    'GITHUB_EVENT_PATH': '/tmp/github_event.json',
    'REPO_ROOT': '/tmp/test_repo',
}

# Set environment variables before importing modules to prevent initialization errors
os.environ.update(TEST_ENV_VARS)

# Now import project modules (after path modification)
from src.config import Config, reset_config, get_config  # noqa: E402
from src.github.github_operations import GitHubOperations  # noqa: E402
from src import merge_handler  # noqa: E402


class TestMergeHandler(unittest.TestCase):
    """Tests for the merge_handler module"""

    def setUp(self):
        """Set up test environment before each test"""
        # Mock sys.exit first to prevent any initialization issues
        self.exit_patcher = patch('sys.exit')
        self.mock_exit = self.exit_patcher.start()

        reset_config()

        # Mock environment variables with complete required vars
        self.env_patcher = patch.dict(os.environ, TEST_ENV_VARS)
        self.env_patcher.start()

        self.config = get_config()

    def tearDown(self):
        """Clean up after each test"""
        self.env_patcher.stop()
        self.exit_patcher.stop()
        reset_config()

    def test_load_github_event_success(self):
        """Test _load_github_event when event file loads successfully"""
        event_data = {"action": "closed", "pull_request": {"merged": True}}
        with patch('builtins.open', mock_open(read_data=json.dumps(event_data))):
            result = merge_handler._load_github_event()
            self.assertEqual(result, event_data)

    def test_validate_pr_event_merged(self):
        """Test _validate_pr_event when PR was merged"""
        event_data = {"action": "closed", "pull_request": {"merged": True, "number": 123}}
        result = merge_handler._validate_pr_event(event_data)
        self.assertEqual(result, {"merged": True, "number": 123})

    def test_validate_pr_event_not_merged(self):
        """Test _validate_pr_event when PR was closed without merging"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the merge_handler module and make it raise SystemExit
        with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            event_data = {"action": "closed", "pull_request": {"merged": False}}
            with self.assertRaises(SystemExit):
                merge_handler._validate_pr_event(event_data)
            mock_module_exit.assert_called_once_with(0)

    def test_validate_pr_event_not_closed(self):
        """Test _validate_pr_event when action is not 'closed'"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the merge_handler module and make it raise SystemExit
        with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            event_data = {"action": "opened"}
            with self.assertRaises(SystemExit):
                merge_handler._validate_pr_event(event_data)
            mock_module_exit.assert_called_once_with(0)

    @patch('src.merge_handler.contrast_api.send_telemetry_data_org')
    @patch('src.merge_handler._notify_remediation_service')
    @patch('src.merge_handler.extract_vulnerability_info')
    @patch('src.merge_handler._extract_remediation_info')
    @patch('src.merge_handler._validate_pr_event')
    @patch('src.merge_handler._load_github_event')
    @patch('src.smartfix.domains.telemetry.telemetry_handler.initialize_telemetry')
    def test_handle_merged_pr_integration(self, mock_init_telemetry, mock_load_event,
                                          mock_validate, mock_extract_remediation,
                                          mock_extract_vuln, mock_notify, mock_send_telemetry):
        """Test handle_merged_pr integration flow"""
        # Mock data
        event_data = {"action": "closed", "pull_request": {"merged": True, "number": 123}}
        pull_request = {"merged": True, "number": 123, "head": {"ref": "smartfix/REM-123"}}

        mock_load_event.return_value = event_data
        mock_validate.return_value = pull_request
        mock_extract_remediation.return_value = ("REM-123", [])
        mock_extract_vuln.return_value = "VULN-456"

        # Call the function
        merge_handler.handle_merged_pr()

        # Verify calls
        mock_init_telemetry.assert_called_once()
        mock_load_event.assert_called_once()
        mock_validate.assert_called_once_with(event_data)
        mock_extract_remediation.assert_called_once_with(pull_request)
        mock_extract_vuln.assert_called_once_with([])
        mock_notify.assert_called_once_with("REM-123")
        mock_send_telemetry.assert_called_once()

    def test_extract_remediation_info_copilot_branch(self):
        """Test _extract_remediation_info with Copilot branch"""
        # Mock objects
        mock_extract_remediation_id = Mock(return_value="REM-456")
        github_ops_mock = Mock(spec=GitHubOperations)
        github_ops_mock.extract_issue_number_from_branch.return_value = 42
        telemetry_mock = Mock()
        # Test data
        pull_request = {
            "head": {"ref": "copilot/fix-42"},
            "labels": [{"name": "smartfix-id:REM-456"}]
        }
        # Need to patch the GitOperations class and not just the constructor
        with patch('src.merge_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.merge_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = merge_handler._extract_remediation_info(pull_request)
        # Assert - only check the result and that functions were called
        self.assertEqual(result, ("REM-456", [{"name": "smartfix-id:REM-456"}]))
        mock_extract_remediation_id.assert_called_once()
        github_ops_mock.extract_issue_number_from_branch.assert_called_once_with("copilot/fix-42")

    def test_extract_remediation_info_claude_branch(self):
        """Test _extract_remediation_info with Claude Code branch"""
        # Mock objects
        mock_extract_remediation_id = Mock(return_value="REM-789")
        github_ops_mock = Mock(spec=GitHubOperations)
        github_ops_mock.extract_issue_number_from_branch.return_value = 75
        telemetry_mock = Mock()
        # Test data
        pull_request = {
            "head": {"ref": "claude/issue-75-20250908-1723"},
            "labels": [{"name": "smartfix-id:REM-789"}]
        }
        # Need to patch the GitOperations class and not just the constructor
        with patch('src.merge_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.merge_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = merge_handler._extract_remediation_info(pull_request)
        # Assert - only check the result and that functions were called
        self.assertEqual(result, ("REM-789", [{"name": "smartfix-id:REM-789"}]))
        mock_extract_remediation_id.assert_called_once()
        github_ops_mock.extract_issue_number_from_branch.assert_called_once_with("claude/issue-75-20250908-1723")

    def test_extract_remediation_info_claude_branch_no_issue_number(self):
        """Test _extract_remediation_info with Claude Code branch without extractable issue number"""
        # Mock objects
        mock_extract_remediation_id = Mock(return_value="REM-789")
        github_ops_mock = Mock(spec=GitHubOperations)
        github_ops_mock.extract_issue_number_from_branch.return_value = None
        telemetry_mock = Mock()
        # Test data
        pull_request = {
            "head": {"ref": "claude/issue-75-20250908-1723"},
            "labels": [{"name": "smartfix-id:REM-789"}]
        }
        # Need to patch the GitOperations class and not just the constructor
        with patch('src.merge_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.merge_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = merge_handler._extract_remediation_info(pull_request)
        # Assert - only check the result and that functions were called
        self.assertEqual(result, ("REM-789", [{"name": "smartfix-id:REM-789"}]))
        mock_extract_remediation_id.assert_called_once()
        github_ops_mock.extract_issue_number_from_branch.assert_called_once_with("claude/issue-75-20250908-1723")

    def test_load_github_event_file_not_found(self):
        """Test _load_github_event when GITHUB_EVENT_PATH not set"""
        with patch.dict(os.environ, {'GITHUB_EVENT_PATH': ''}, clear=False):
            with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_exit:
                with self.assertRaises(SystemExit):
                    merge_handler._load_github_event()
                mock_exit.assert_called_once_with(1)

    def test_load_github_event_json_parse_error(self):
        """Test _load_github_event when JSON parsing fails"""
        with patch('builtins.open', mock_open(read_data="invalid json")):
            with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_exit:
                with self.assertRaises(SystemExit):
                    merge_handler._load_github_event()
                mock_exit.assert_called_once_with(1)

    def test_extract_remediation_info_missing_branch_name(self):
        """Test _extract_remediation_info when branch name is missing"""
        pull_request = {"head": {}}  # Missing 'ref'
        with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_exit:
            with self.assertRaises(SystemExit):
                merge_handler._extract_remediation_info(pull_request)
            mock_exit.assert_called_once_with(1)

    def test_extract_remediation_info_smartfix_branch(self):
        """Test _extract_remediation_info with SmartFix branch"""
        mock_extract_from_branch = Mock(return_value="REM-555")
        telemetry_mock = Mock()
        pull_request = {
            "head": {"ref": "smartfix/REM-555-fix-sql-injection"},
            "labels": []
        }
        with patch('src.merge_handler.extract_remediation_id_from_branch', mock_extract_from_branch):
            with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                result = merge_handler._extract_remediation_info(pull_request)
        self.assertEqual(result, ("REM-555", []))
        mock_extract_from_branch.assert_called_once_with("smartfix/REM-555-fix-sql-injection")

    def test_extract_remediation_info_no_remediation_id_external_agent(self):
        """Test _extract_remediation_info when remediation ID cannot be extracted from external agent branch"""
        mock_extract_from_labels = Mock(return_value=None)
        pull_request = {
            "head": {"ref": "copilot/fix-123"},
            "labels": []
        }
        with patch('src.merge_handler.extract_remediation_id_from_labels', mock_extract_from_labels):
            with patch('src.merge_handler.GitHubOperations'):
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry'):
                    with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_exit:
                        with self.assertRaises(SystemExit):
                            merge_handler._extract_remediation_info(pull_request)
                        mock_exit.assert_called_once_with(1)

    def test_extract_remediation_info_smartfix_branch_with_label(self):
        """Test _extract_remediation_info with SmartFix branch that has a smartfix-id label."""
        pull_request = {
            "head": {"ref": "smartfix/remediation-REM-777"},
            "labels": [{"name": "smartfix-id:REM-777"}]
        }
        telemetry_mock = Mock()
        with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
            result = merge_handler._extract_remediation_info(pull_request)
        self.assertEqual(result, ("REM-777", [{"name": "smartfix-id:REM-777"}]))

    @patch('src.merge_handler.contrast_api.notify_remediation_pr_merged_org')
    def test_notify_remediation_service_calls_org_endpoint(self, mock_notify_merged):
        """Test _notify_remediation_service calls the org-level merged endpoint without appId."""
        mock_notify_merged.return_value = True

        merge_handler._notify_remediation_service("test-rem-id")

        mock_notify_merged.assert_called_once_with(
            remediation_id="test-rem-id",
            contrast_host=self.config.CONTRAST_HOST,
            contrast_org_id=self.config.CONTRAST_ORG_ID,
            contrast_auth_key=self.config.CONTRAST_AUTHORIZATION_KEY,
            contrast_api_key=self.config.CONTRAST_API_KEY
        )

    def test_extract_remediation_info_no_remediation_id_smartfix(self):
        """Test _extract_remediation_info when remediation ID cannot be extracted from SmartFix branch"""
        mock_extract_from_branch = Mock(return_value=None)
        pull_request = {
            "head": {"ref": "smartfix/invalid-branch-name"},
            "labels": []
        }
        with patch('src.merge_handler.extract_remediation_id_from_branch', mock_extract_from_branch):
            with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry'):
                with patch('src.merge_handler.sys.exit', side_effect=SystemExit) as mock_exit:
                    with self.assertRaises(SystemExit):
                        merge_handler._extract_remediation_info(pull_request)
                    mock_exit.assert_called_once_with(1)

    # Pure-function coverage for extract_vulnerability_info moved to
    # test_github_operations.py (AIML-858) — it's no longer defined here.

    @patch('src.merge_handler.get_config')
    @patch('src.merge_handler.contrast_api.notify_remediation_pr_merged_org')
    def test_notify_remediation_service_success(self, mock_notify, mock_get_config):
        """Test _notify_remediation_service when notification succeeds"""
        mock_config = Mock(spec=Config)
        mock_config.CONTRAST_HOST = "test.contrastsecurity.com"
        mock_config.CONTRAST_ORG_ID = "test-org"
        mock_config.CONTRAST_AUTHORIZATION_KEY = "test-auth"
        mock_config.CONTRAST_API_KEY = "test-api"
        mock_get_config.return_value = mock_config
        mock_notify.return_value = True

        merge_handler._notify_remediation_service("REM-123")

        mock_notify.assert_called_once_with(
            remediation_id="REM-123",
            contrast_host="test.contrastsecurity.com",
            contrast_org_id="test-org",
            contrast_auth_key="test-auth",
            contrast_api_key="test-api"
        )

    @patch('src.merge_handler.get_config')
    @patch('src.merge_handler.contrast_api.notify_remediation_pr_merged_org')
    def test_notify_remediation_service_failure(self, mock_notify, mock_get_config):
        """Test _notify_remediation_service when notification fails"""
        mock_config = Mock(spec=Config)
        mock_config.CONTRAST_HOST = "test.contrastsecurity.com"
        mock_config.CONTRAST_ORG_ID = "test-org"
        mock_config.CONTRAST_AUTHORIZATION_KEY = "test-auth"
        mock_config.CONTRAST_API_KEY = "test-api"
        mock_get_config.return_value = mock_config
        mock_notify.return_value = False

        merge_handler._notify_remediation_service("REM-456")

        mock_notify.assert_called_once_with(
            remediation_id="REM-456",
            contrast_host="test.contrastsecurity.com",
            contrast_org_id="test-org",
            contrast_auth_key="test-auth",
            contrast_api_key="test-api"
        )


class TestCleanupSmartfixLabels(unittest.TestCase):
    """Tests for merge_handler._cleanup_smartfix_labels."""

    def setUp(self):
        self.exit_patcher = patch('sys.exit')
        self.mock_exit = self.exit_patcher.start()
        reset_config()

    def tearDown(self):
        self.exit_patcher.stop()
        reset_config()

    def _build_mock_ops(self, smartfix_label_names, issue_number=None,
                        remove_pr_ok=True, remove_issue_ok=True):
        ops = Mock(spec=GitHubOperations)
        ops.filter_smartfix_labels.return_value = smartfix_label_names
        ops.extract_issue_number_from_branch.return_value = issue_number
        ops.extract_issue_number_from_pr_body.return_value = None
        ops.remove_labels_from_pr.return_value = remove_pr_ok
        ops.remove_labels_from_issue.return_value = remove_issue_ok
        return ops

    def test_internal_smartfix_branch_removes_pr_labels_only(self):
        """Internal smartfix branch: remove from PR, never touch any issue."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}, {"name": "wontfix"},
                  {"name": "contrast-vuln-id:VULN-xyz"}]
        ops = self._build_mock_ops(["smartfix-id:abc", "contrast-vuln-id:VULN-xyz"])

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(
            99, ["smartfix-id:abc", "contrast-vuln-id:VULN-xyz"]
        )
        ops.remove_labels_from_issue.assert_not_called()
        ops.extract_issue_number_from_branch.assert_not_called()

    def test_claude_issue_branch_also_removes_issue_labels(self):
        """External-agent claude/issue- branch: remove from PR and from linked issue."""
        pull_request = {"number": 99, "head": {"ref": "claude/issue-75-20250908-1723"}}
        labels = [{"name": "smartfix-id:abc"}, {"name": "contrast-vuln-id:VULN-xyz"}]
        ops = self._build_mock_ops(
            ["smartfix-id:abc", "contrast-vuln-id:VULN-xyz"], issue_number=75
        )

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(
            99, ["smartfix-id:abc", "contrast-vuln-id:VULN-xyz"]
        )
        ops.extract_issue_number_from_branch.assert_called_once_with("claude/issue-75-20250908-1723")
        ops.remove_labels_from_issue.assert_called_once_with(
            75, ["smartfix-id:abc", "contrast-vuln-id:VULN-xyz"]
        )

    def test_copilot_fix_branch_also_removes_issue_labels(self):
        """External-agent copilot/fix branch: remove from PR and from linked issue."""
        pull_request = {"number": 99, "head": {"ref": "copilot/fix-42"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], issue_number=42)

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(99, ["smartfix-id:abc"])
        ops.remove_labels_from_issue.assert_called_once_with(42, ["smartfix-id:abc"])

    def test_no_smartfix_labels_is_a_noop(self):
        """No SmartFix labels: do not touch the PR or issue at all."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "bug"}, {"name": "wontfix"}]
        ops = self._build_mock_ops([])

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_not_called()
        ops.remove_labels_from_issue.assert_not_called()

    def test_missing_pr_number_is_a_noop(self):
        """No PR number: nothing to clean."""
        pull_request = {"head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"])

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_not_called()
        ops.remove_labels_from_issue.assert_not_called()
        ops.filter_smartfix_labels.assert_not_called()

    def test_remove_failure_does_not_raise(self):
        """remove_labels_from_pr returning False does not propagate as an exception."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], remove_pr_ok=False)

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            try:
                merge_handler._cleanup_smartfix_labels(pull_request, labels)
            except Exception as e:
                self.fail(f"_cleanup_smartfix_labels raised: {e}")

    def test_external_agent_with_unparseable_issue_skips_issue_cleanup(self):
        """External-agent branch but issue number can't be extracted: skip issue removal, not raise."""
        pull_request = {"number": 99, "head": {"ref": "claude/issue-bogus"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], issue_number=None)

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(99, ["smartfix-id:abc"])
        ops.remove_labels_from_issue.assert_not_called()

    def test_copilot_slug_branch_removes_issue_labels_using_issue_from_pr_body(self):
        """Current copilot/<slug> branch has no issue number, so it is taken from the PR body."""
        pull_request = {"number": 18, "body": "Fixes #17", "head": {"ref": "copilot/gu0g-a8yr-fix-sql-injection-fed660cd"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], issue_number=None)
        ops.extract_issue_number_from_pr_body.return_value = 17

        with patch('src.merge_handler.GitHubOperations', return_value=ops):
            merge_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.extract_issue_number_from_pr_body.assert_called_once_with("Fixes #17", ["smartfix-id:abc"])
        ops.remove_labels_from_issue.assert_called_once_with(17, ["smartfix-id:abc"])

    def test_extract_remediation_info_copilot_slug_branch(self):
        """Current copilot/<slug> branch is recognized as Copilot and the issue comes from the PR body."""
        github_ops_mock = Mock(spec=GitHubOperations)
        github_ops_mock.extract_issue_number_from_branch.return_value = None
        github_ops_mock.extract_issue_number_from_pr_body.return_value = 17
        pull_request = {
            "head": {"ref": "copilot/gu0g-a8yr-fix-sql-injection-fed660cd"},
            "body": "Fixes #17",
            "labels": [{"name": "smartfix-id:REM-456"}]
        }

        with patch('src.merge_handler.GitHubOperations', return_value=github_ops_mock):
            with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry') as telemetry_mock:
                result = merge_handler._extract_remediation_info(pull_request)

        self.assertEqual(result[0], "REM-456")
        telemetry_mock.assert_any_call("additionalAttributes.codingAgent", "EXTERNAL-GITHUB_COPILOT")
        telemetry_mock.assert_any_call("additionalAttributes.externalIssueNumber", 17)

    def test_unexpected_exception_is_swallowed(self):
        """An unexpected exception (e.g. GitHubOperations construction failure) is logged, not re-raised."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]

        with patch('src.merge_handler.GitHubOperations',
                   side_effect=RuntimeError("config blew up")):
            try:
                merge_handler._cleanup_smartfix_labels(pull_request, labels)
            except Exception as e:
                self.fail(f"_cleanup_smartfix_labels propagated exception: {e}")


if __name__ == '__main__':
    unittest.main()
