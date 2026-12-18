# -
# #%L
# Contrast AI SmartFix
# %%
# Copyright (C) 2026 Contrast Security, Inc.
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
GitHub-specific constants for the SmartFix action.
"""

# GitHub API Limits
# GitHub recommends keeping PR/issue bodies under 65536 chars
# We use a conservative limit to ensure reliable delivery
GITHUB_MAX_PR_BODY_SIZE = 32000
GITHUB_MAX_ISSUE_BODY_SIZE = 32000

# GitHub API Query Limits
GITHUB_PR_LIST_LIMIT = 100

# How long to wait for Copilot to finish its work once its PR has been found (60 checks x 30s = 30 minutes).
# Copilot opens its draft PR early, and its runs have been seen to take 20 minutes or more.
COPILOT_WORK_POLL_SECONDS = 30
COPILOT_WORK_MAX_ATTEMPTS = 60

# SmartFix-managed PR/issue label prefixes — used to identify labels SmartFix
# attaches (and now removes on PR close/merge).
SMARTFIX_LABEL_PREFIXES = ("smartfix-id:", "contrast-vuln-id:", "contrast-issue-id:")
