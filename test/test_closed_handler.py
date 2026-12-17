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

import unittest
from unittest.mock import patch, mock_open, Mock
import os
import json

from src.config import reset_config, get_config  # noqa: E402
from src.github.github_operations import GitHubOperations  # noqa: E402
from src import closed_handler  # noqa: E402


class TestClosedHandler(unittest.TestCase):
    """Tests for the closed_handler module"""

    def setUp(self):
        """Set up test environment before each test"""
        # Mock sys.exit first to prevent any initialization issues
        self.exit_patcher = patch('sys.exit')
        self.mock_exit = self.exit_patcher.start()

        reset_config()
        self.config = get_config()

    def tearDown(self):
        """Clean up after each test"""
        self.exit_patcher.stop()
        reset_config()

    def test_get_pr_changed_files_count_success(self):
        """Test get_pr_changed_files_count when gh command succeeds"""
        with patch('src.github.github_operations.run_command') as mock_run_command:
            mock_run_command.return_value = "3"

            from src.github.github_operations import GitHubOperations
            github_ops = GitHubOperations()
            result = github_ops.get_pr_changed_files_count(123)

            self.assertEqual(result, 3)
            mock_run_command.assert_called_once_with(
                ['gh', 'pr', 'view', '123', '--json', 'changedFiles', '--jq', '.changedFiles'],
                env=unittest.mock.ANY,
                check=False
            )

    def test_get_pr_changed_files_count_zero_files(self):
        """Test get_pr_changed_files_count when PR has zero changed files"""
        with patch('src.github.github_operations.run_command') as mock_run_command:
            mock_run_command.return_value = "0"

            from src.github.github_operations import GitHubOperations
            github_ops = GitHubOperations()
            result = github_ops.get_pr_changed_files_count(123)

            self.assertEqual(result, 0)

    def test_get_pr_changed_files_count_command_failure(self):
        """Test get_pr_changed_files_count when gh command fails"""
        with patch('src.github.github_operations.run_command') as mock_run_command:
            mock_run_command.return_value = None

            from src.github.github_operations import GitHubOperations
            github_ops = GitHubOperations()
            result = github_ops.get_pr_changed_files_count(123)

            self.assertEqual(result, -1)

    def test_get_pr_changed_files_count_invalid_response(self):
        """Test get_pr_changed_files_count when gh returns invalid data"""
        with patch('src.github.github_operations.run_command') as mock_run_command:
            mock_run_command.return_value = "invalid_number"

            from src.github.github_operations import GitHubOperations
            github_ops = GitHubOperations()
            result = github_ops.get_pr_changed_files_count(123)

            self.assertEqual(result, -1)

    @patch('src.closed_handler.contrast_api.notify_remediation_failed_org')
    @patch('src.github.github_operations.GitHubOperations.get_pr_changed_files_count')
    def test_notify_remediation_service_zero_changes(self, mock_get_count, mock_notify_failed):
        """Test _notify_remediation_service when PR has zero changed files"""
        mock_get_count.return_value = 0
        mock_notify_failed.return_value = True

        closed_handler._notify_remediation_service("test-remediation-id", pr_number=123)

        mock_get_count.assert_called_once_with(123)
        mock_notify_failed.assert_called_once_with(
            remediation_id="test-remediation-id",
            failure_category="GENERATE_PR_FAILURE",
            contrast_host=self.config.CONTRAST_HOST,
            contrast_org_id=self.config.CONTRAST_ORG_ID,
            contrast_auth_key=self.config.CONTRAST_AUTHORIZATION_KEY,
            contrast_api_key=self.config.CONTRAST_API_KEY
        )

    @patch('src.closed_handler.contrast_api.notify_remediation_pr_closed_org')
    @patch('src.github.github_operations.GitHubOperations.get_pr_changed_files_count')
    def test_notify_remediation_service_with_changes(self, mock_get_count, mock_notify_closed):
        """Test _notify_remediation_service when PR has changed files"""
        mock_get_count.return_value = 3
        mock_notify_closed.return_value = True

        closed_handler._notify_remediation_service("test-remediation-id", pr_number=123)

        mock_get_count.assert_called_once_with(123)
        mock_notify_closed.assert_called_once_with(
            remediation_id="test-remediation-id",
            contrast_host=self.config.CONTRAST_HOST,
            contrast_org_id=self.config.CONTRAST_ORG_ID,
            contrast_auth_key=self.config.CONTRAST_AUTHORIZATION_KEY,
            contrast_api_key=self.config.CONTRAST_API_KEY
        )

    @patch('src.closed_handler.contrast_api.notify_remediation_pr_closed_org')
    def test_notify_remediation_service_no_pr_number(self, mock_notify_closed):
        """Test _notify_remediation_service when no PR number provided (legacy behavior)"""
        mock_notify_closed.return_value = True

        closed_handler._notify_remediation_service("test-remediation-id", pr_number=None)

        mock_notify_closed.assert_called_once_with(
            remediation_id="test-remediation-id",
            contrast_host=self.config.CONTRAST_HOST,
            contrast_org_id=self.config.CONTRAST_ORG_ID,
            contrast_auth_key=self.config.CONTRAST_AUTHORIZATION_KEY,
            contrast_api_key=self.config.CONTRAST_API_KEY
        )

    @patch('src.closed_handler.contrast_api.notify_remediation_failed_org')
    @patch('src.github.github_operations.GitHubOperations.get_pr_changed_files_count')
    def test_notify_remediation_service_get_count_error(self, mock_get_count, mock_notify_failed):
        """Test _notify_remediation_service when getting changed files count fails"""
        mock_get_count.return_value = -1  # Error case
        mock_notify_failed.return_value = True

        with patch('src.closed_handler.contrast_api.notify_remediation_pr_closed_org') as mock_notify_closed:
            mock_notify_closed.return_value = True

            closed_handler._notify_remediation_service("test-remediation-id", pr_number=123)

            mock_get_count.assert_called_once_with(123)
            # Should fall back to standard closed notification since count failed
            mock_notify_closed.assert_called_once()
            mock_notify_failed.assert_not_called()

    def test_extract_remediation_info_smartfix_branch_with_label(self):
        """Test _extract_remediation_info with SmartFix branch that has a smartfix-id label."""
        pull_request = {
            "head": {"ref": "smartfix/remediation-REM-555"},
            "labels": [{"name": "smartfix-id:REM-555"}]
        }
        telemetry_mock = Mock()
        with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
            result = closed_handler._extract_remediation_info(pull_request)
        self.assertEqual(result, ("REM-555", [{"name": "smartfix-id:REM-555"}]))

    def test_extract_remediation_info_smartfix_branch_no_label(self):
        """Test _extract_remediation_info with SmartFix branch falling back to branch name."""
        pull_request = {
            "head": {"ref": "smartfix/remediation-REM-999"},
            "labels": []
        }
        telemetry_mock = Mock()
        with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
            result = closed_handler._extract_remediation_info(pull_request)
        self.assertEqual(result[0], "REM-999")

    # Pure-function coverage for extract_vulnerability_info moved to
    # test_github_operations.py (AIML-858) — it's no longer defined here.

    def test_load_github_event_missing_path(self):
        """Test _load_github_event when GITHUB_EVENT_PATH is not set"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the closed_handler module and make it raise SystemExit
        with patch('src.closed_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(SystemExit):
                    closed_handler._load_github_event()
                mock_module_exit.assert_called_once_with(1)

    def test_load_github_event_file_not_found(self):
        """Test _load_github_event when event file doesn't exist"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the closed_handler module and make it raise SystemExit
        with patch('src.closed_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            with patch('builtins.open', side_effect=FileNotFoundError):
                with self.assertRaises(SystemExit):
                    closed_handler._load_github_event()
                mock_module_exit.assert_called_once_with(1)

    def test_load_github_event_success(self):
        """Test _load_github_event when event file loads successfully"""
        event_data = {"action": "closed", "pull_request": {"merged": False}}
        with patch('builtins.open', mock_open(read_data=json.dumps(event_data))):
            result = closed_handler._load_github_event()
            self.assertEqual(result, event_data)

    def test_validate_pr_event_not_closed(self):
        """Test _validate_pr_event when action is not 'closed'"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the closed_handler module and make it raise SystemExit
        with patch('src.closed_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            event_data = {"action": "opened"}
            with self.assertRaises(SystemExit):
                closed_handler._validate_pr_event(event_data)
            mock_module_exit.assert_called_once_with(0)

    def test_validate_pr_event_merged(self):
        """Test _validate_pr_event when PR was merged"""
        # Reset the mock to clear any previous calls
        self.mock_exit.reset_mock()

        # Patch sys.exit specifically in the closed_handler module and make it raise SystemExit
        with patch('src.closed_handler.sys.exit', side_effect=SystemExit) as mock_module_exit:
            event_data = {"action": "closed", "pull_request": {"merged": True}}
            with self.assertRaises(SystemExit):
                closed_handler._validate_pr_event(event_data)
            mock_module_exit.assert_called_once_with(0)

    def test_validate_pr_event_success(self):
        """Test _validate_pr_event when PR was closed without merging"""
        event_data = {"action": "closed", "pull_request": {"merged": False, "number": 123}}
        result = closed_handler._validate_pr_event(event_data)
        self.assertEqual(result, {"merged": False, "number": 123})

    @patch('src.closed_handler.contrast_api.send_telemetry_data_org')
    @patch('src.closed_handler._notify_remediation_service')
    @patch('src.closed_handler.extract_vulnerability_info')
    @patch('src.closed_handler._extract_remediation_info')
    @patch('src.closed_handler._validate_pr_event')
    @patch('src.closed_handler._load_github_event')
    @patch('src.smartfix.domains.telemetry.telemetry_handler.initialize_telemetry')
    def test_handle_closed_pr_integration(self, mock_init_telemetry, mock_load_event,
                                          mock_validate, mock_extract_remediation,
                                          mock_extract_vuln, mock_notify, mock_send_telemetry):
        """Test handle_closed_pr integration flow"""
        # Mock data
        event_data = {"action": "closed", "pull_request": {"merged": False, "number": 123}}
        pull_request = {"merged": False, "number": 123, "head": {"ref": "smartfix/remediation-REM-123"}}

        mock_load_event.return_value = event_data
        mock_validate.return_value = pull_request
        mock_extract_remediation.return_value = ("REM-123", [])
        mock_extract_vuln.return_value = "VULN-456"

        # Call the function
        closed_handler.handle_closed_pr()

        # Verify calls
        mock_init_telemetry.assert_called_once()
        mock_load_event.assert_called_once()
        mock_validate.assert_called_once_with(event_data)
        mock_extract_remediation.assert_called_once_with(pull_request)
        mock_extract_vuln.assert_called_once_with([])
        mock_notify.assert_called_once_with("REM-123", 123)
        mock_send_telemetry.assert_called_once()

    # New test with proper indentation and simpler structure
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
        # Need to patch the GitHubOperations class (method moved from GitOperations)
        with patch('src.closed_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.closed_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = closed_handler._extract_remediation_info(pull_request)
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
        # Need to patch the GitHubOperations class (method moved from GitOperations)
        with patch('src.closed_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.closed_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = closed_handler._extract_remediation_info(pull_request)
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
        # Need to patch the GitHubOperations class (method moved from GitOperations)
        with patch('src.closed_handler.extract_remediation_id_from_labels', mock_extract_remediation_id):
            with patch('src.closed_handler.GitHubOperations') as mock_github_ops_class:
                # Return our mock instance when the class is instantiated
                mock_github_ops_class.return_value = github_ops_mock
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry', telemetry_mock):
                    # Execute
                    result = closed_handler._extract_remediation_info(pull_request)
        # Assert - only check the result and that functions were called
        self.assertEqual(result, ("REM-789", [{"name": "smartfix-id:REM-789"}]))
        mock_extract_remediation_id.assert_called_once()
        github_ops_mock.extract_issue_number_from_branch.assert_called_once_with("claude/issue-75-20250908-1723")

    def test_extract_remediation_info_copilot_sets_telemetry_string(self):
        """codingAgent telemetry is set to 'EXTERNAL-GITHUB_COPILOT' for copilot branches."""
        telemetry_calls = []
        pull_request = {
            "head": {"ref": "copilot/fix-99"},
            "labels": [{"name": "smartfix-id:REM-001"}]
        }
        with patch('src.closed_handler.extract_remediation_id_from_labels', return_value="REM-001"):
            with patch('src.closed_handler.GitHubOperations') as mock_cls:
                mock_cls.return_value.extract_issue_number_from_branch.return_value = 99
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry',
                           side_effect=lambda k, v: telemetry_calls.append((k, v))):
                    closed_handler._extract_remediation_info(pull_request)

        coding_agent_call = next(
            (v for k, v in telemetry_calls if k == "additionalAttributes.codingAgent"), None
        )
        self.assertEqual(coding_agent_call, "EXTERNAL-GITHUB_COPILOT")

    def test_extract_remediation_info_claude_sets_telemetry_string(self):
        """codingAgent telemetry is set to 'EXTERNAL-CLAUDE_CODE' for claude branches."""
        telemetry_calls = []
        pull_request = {
            "head": {"ref": "claude/issue-42-20250101-1200"},
            "labels": [{"name": "smartfix-id:REM-002"}]
        }
        with patch('src.closed_handler.extract_remediation_id_from_labels', return_value="REM-002"):
            with patch('src.closed_handler.GitHubOperations') as mock_cls:
                mock_cls.return_value.extract_issue_number_from_branch.return_value = 42
                with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry',
                           side_effect=lambda k, v: telemetry_calls.append((k, v))):
                    closed_handler._extract_remediation_info(pull_request)

        coding_agent_call = next(
            (v for k, v in telemetry_calls if k == "additionalAttributes.codingAgent"), None
        )
        self.assertEqual(coding_agent_call, "EXTERNAL-CLAUDE_CODE")

    def test_extract_remediation_info_smartfix_sets_telemetry_string(self):
        """codingAgent telemetry is set to 'INTERNAL-SMARTFIX' for smartfix branches."""
        telemetry_calls = []
        pull_request = {
            "head": {"ref": "smartfix/fix-some-vuln"},
            "labels": [{"name": "smartfix-id:REM-003"}]
        }
        with patch('src.closed_handler.extract_remediation_id_from_labels', return_value="REM-003"):
            with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry',
                       side_effect=lambda k, v: telemetry_calls.append((k, v))):
                closed_handler._extract_remediation_info(pull_request)

        coding_agent_call = next(
            (v for k, v in telemetry_calls if k == "additionalAttributes.codingAgent"), None
        )
        self.assertEqual(coding_agent_call, "INTERNAL-SMARTFIX")


class TestCleanupSmartfixLabels(unittest.TestCase):
    """Tests for closed_handler._cleanup_smartfix_labels."""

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

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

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

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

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

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(99, ["smartfix-id:abc"])
        ops.remove_labels_from_issue.assert_called_once_with(42, ["smartfix-id:abc"])

    def test_no_smartfix_labels_is_a_noop(self):
        """No SmartFix labels: do not touch the PR or issue at all."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "bug"}, {"name": "wontfix"}]
        ops = self._build_mock_ops([])

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_not_called()
        ops.remove_labels_from_issue.assert_not_called()

    def test_missing_pr_number_is_a_noop(self):
        """No PR number: nothing to clean."""
        pull_request = {"head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"])

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_not_called()
        ops.remove_labels_from_issue.assert_not_called()
        ops.filter_smartfix_labels.assert_not_called()

    def test_remove_failure_does_not_raise(self):
        """remove_labels_from_pr returning False does not propagate as an exception."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], remove_pr_ok=False)

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            try:
                closed_handler._cleanup_smartfix_labels(pull_request, labels)
            except Exception as e:
                self.fail(f"_cleanup_smartfix_labels raised: {e}")

    def test_external_agent_with_unparseable_issue_skips_issue_cleanup(self):
        """External-agent branch but issue number can't be extracted: skip issue removal, not raise."""
        pull_request = {"number": 99, "head": {"ref": "claude/issue-bogus"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], issue_number=None)

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

        ops.remove_labels_from_pr.assert_called_once_with(99, ["smartfix-id:abc"])
        ops.remove_labels_from_issue.assert_not_called()

    def test_copilot_slug_branch_removes_issue_labels_using_issue_from_pr_body(self):
        """Current copilot/<slug> branch has no issue number, so it is taken from the PR body."""
        pull_request = {"number": 18, "body": "Fixes #17", "head": {"ref": "copilot/gu0g-a8yr-fix-sql-injection-fed660cd"}}
        labels = [{"name": "smartfix-id:abc"}]
        ops = self._build_mock_ops(["smartfix-id:abc"], issue_number=None)
        ops.extract_issue_number_from_pr_body.return_value = 17

        with patch('src.closed_handler.GitHubOperations', return_value=ops):
            closed_handler._cleanup_smartfix_labels(pull_request, labels)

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

        with patch('src.closed_handler.GitHubOperations', return_value=github_ops_mock):
            with patch('src.smartfix.domains.telemetry.telemetry_handler.update_telemetry') as telemetry_mock:
                result = closed_handler._extract_remediation_info(pull_request)

        self.assertEqual(result[0], "REM-456")
        telemetry_mock.assert_any_call("additionalAttributes.codingAgent", "EXTERNAL-GITHUB_COPILOT")
        telemetry_mock.assert_any_call("additionalAttributes.externalIssueNumber", 17)

    def test_unexpected_exception_is_swallowed(self):
        """An unexpected exception (e.g. GitHubOperations construction failure) is logged, not re-raised."""
        pull_request = {"number": 99, "head": {"ref": "smartfix/remediation-abc"}}
        labels = [{"name": "smartfix-id:abc"}]

        with patch('src.closed_handler.GitHubOperations',
                   side_effect=RuntimeError("config blew up")):
            try:
                closed_handler._cleanup_smartfix_labels(pull_request, labels)
            except Exception as e:
                self.fail(f"_cleanup_smartfix_labels propagated exception: {e}")


if __name__ == '__main__':
    unittest.main()
