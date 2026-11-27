#!/usr/bin/env python3
"""
BitBadger: a Bitbucket Cloud security configuration auditor.

Checks Bitbucket's own config via its REST API (permissions, branch
protections, webhooks, pipeline variables, headers, CORS). Doesn't clone repos
or look at code. Secret scanning is a separate tool's job (Kingfisher).

Takes no client/workspace values except via --workspace and env vars, so copy
it to a new engagement folder and it just works.

Read-only, GET requests only, nothing it does can change the workspace.

Runs quietly by default and groups findings at the end. Pass --verbose on
`audit` to watch it work through each repo and call out critical/high
findings as it finds them.

Usage:
    export BB_TOKEN="<api token or access token>"
    # If using an Atlassian API token (email + token Basic auth), also set:
    export BB_EMAIL="you@example.com"

    python3 bitbadger.py audit --workspace <workspace-slug> --role admin \
        --out admin-run.json --report admin-report.md

    # ... after downgrading the account to standard-user permissions ...

    python3 bitbadger.py audit --workspace <workspace-slug> --role standard \
        --out standard-run.json --report standard-report.md

    python3 bitbadger.py compare --admin admin-run.json --standard standard-run.json \
        --report diff-report.md
"""

VERSION = "0.2.0"
import argparse
import base64
import csv
import html
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

import requests

API_BASE = "https://api.bitbucket.org/2.0/"
WEB_BASE = "https://bitbucket.org/"
ASSETS_DIR = Path(__file__).resolve().parent / "assets"

PRIVATE_IP_RE = re.compile(
    r"^(localhost|127\.|10\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"
)

SENSITIVE_VAR_NAME_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|credential|private[_-]?key)", re.I
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "manual", "out-of-scope"]


def rgb(r, g, b):
    return f"38;2;{r};{g};{b}"


# Fixed colors, same every run regardless of what's present. 16-color ANSI
# can't do a real orange, hence 24-bit true color (same as the brand pack banners).
SEVERITY_STYLE = {
    "critical":     (rgb(103, 58, 183), "CRITICAL"),     # dark purple
    "high":         (rgb(229, 57, 53),  "HIGH"),         # red
    "medium":       (rgb(255, 152, 0),  "MEDIUM"),       # orange
    "low":          (rgb(251, 192, 45), "LOW"),          # yellow
    "info":         (rgb(158, 158, 158),"INFO"),         # grey
    "manual":       (rgb(33, 150, 243), "MANUAL"),       # blue, not a risk rating
    "out-of-scope": (rgb(97, 97, 97),   "OUT OF SCOPE"), # dark grey, not applicable
}

# Markdown can't do ANSI color, so the report uses colored emoji circles instead.
SEVERITY_EMOJI = {
    "critical": "🟣", "high": "🔴", "medium": "🟠",
    "low": "🟡", "info": "⚪", "manual": "🔵", "out-of-scope": "⚫",
}

LABEL_COLOR = rgb(100, 181, 246)  # field labels like "Detail:" always use this blue

# worth interrupting the progress line for as they're found
LIVE_SEVERITIES = {"critical", "high"}

COLOR_ENABLED = sys.stderr.isatty() and os.environ.get("NO_COLOR") is None
LIVE_ANNOUNCE_ENABLED = False


def paint(text, code):
    if not COLOR_ENABLED:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def label(text):
    return paint(text, LABEL_COLOR)


def _load_banner(name):
    """Colored .ans if color is enabled, plain .txt otherwise. Falls back to a
    one-liner if assets/ isn't there."""
    ext = "ans" if COLOR_ENABLED else "txt"
    path = ASSETS_DIR / f"{name}.{ext}"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return f"🦡  BitBadger v{VERSION}. Sniffs out Bitbucket misconfigurations.\n"
    return text.replace("{version}", VERSION)


def print_scan_banner():
    sys.stderr.write(_load_banner("banner-compact"))
    sys.stderr.write("\n")


def print_help_banner():
    sys.stderr.write(_load_banner("banner-stacked"))
    sys.stderr.write("\n")


def log_line(level, message):
    ts = datetime.now(timezone.utc).strftime("%d-%m-%Y %H:%M")
    sys.stderr.write(f"{ts}\t{level}\tbitbadger\t{message}\n")


def pretty_ts(iso_string):
    """'25-11-2026 11:31' instead of full ISO-8601, for reports a human reads."""
    try:
        dt = datetime.fromisoformat(iso_string.replace("Z", "+00:00"))
    except ValueError:
        return iso_string
    return dt.strftime("%d-%m-%Y %H:%M")


# Severity, title, CSV filename slug and references per check. Severities are
# weighed against Atlassian's own docs and published conventions (OWASP, AWS,
# Cortex, OpenSSF), not picked arbitrarily. Missing branch protection is medium
# not high, since it still needs an attacker with existing write access.
CHECK_REGISTRY = {
    "workspace-fetch": {
        "severity": "manual", "title": "Workspace unreachable", "csv_name": None,
        "description": "The workspace could not be fetched with the token/role used for this run.",
        "remediation": "Re-check with sufficient token scope and account permission, then re-run.",
        "references": [],
    },
    "workspace-visibility": {
        "severity": "high", "title": "Workspace is not private", "csv_name": None,
        "description": "The workspace itself is marked public, so every project and repository inside "
                        "it is discoverable, and potentially readable, by anyone on the internet unless "
                        "each one explicitly overrides visibility to private.",
        "remediation": "Set the workspace to private under Workspace settings > General, then audit "
                       "every project/repository inside it for any that were relying on that public default.",
        "references": [
            ("Bitbucket Cloud: Create your workspace", "https://support.atlassian.com/bitbucket-cloud/docs/create-your-workspace/"),
        ]},
    "workspace-permissions": {
        "severity": "info", "title": "Workspace owner count", "csv_name": None,
        "description": "Snapshot of workspace membership and how many accounts hold the Owner role, "
                        "which inherits admin on every project and repository in the workspace.",
        "remediation": "Review the Owner list and remove the role from any account that doesn't need "
                       "full workspace-wide administrative control.",
        "references": [
            ("Bitbucket Cloud: Create your workspace", "https://support.atlassian.com/bitbucket-cloud/docs/create-your-workspace/"),
        ]},
    "snippet-public": {
        "severity": "medium", "title": "Public snippet exposed", "csv_name": "public-snippets",
        "description": "A workspace snippet is set to public, making it readable by anyone on the "
                        "internet, including people without a Bitbucket account, and editable by any "
                        "workspace member if it's workspace-owned.",
        "remediation": "Set the snippet's visibility to private, and rotate any credential or secret "
                       "that was ever pasted into it while it was public.",
        "references": [
            ("Bitbucket Cloud: Snippets overview", "https://support.atlassian.com/bitbucket-cloud/docs/snippets-overview/"),
        ]},
    "project-visibility": {
        "severity": "high", "title": "Project is not private", "csv_name": "public-projects",
        "description": "The project is marked public. Project visibility cascades to every repository "
                        "inside it unless a repository explicitly overrides it, so a public project can "
                        "expose source code that was never meant to be discoverable.",
        "remediation": "Set the project to private under Project settings > Details, and audit any "
                       "repository-level visibility overrides inside it.",
        "references": [
            ("Bitbucket Cloud: Create a project", "https://support.atlassian.com/bitbucket-cloud/docs/create-a-project/"),
        ]},
    "repo-visibility": {
        "severity": "high", "title": "Repository is not private", "csv_name": "public-repositories",
        "description": "The repository is public, so its full source code, commit history and "
                        "branches are readable by anyone on the internet.",
        "remediation": "Set the repository to private under Repository settings > Repository details. "
                       "Treat anything already pushed while it was public as potentially exposed and "
                       "rotate any secrets that may have been committed.",
        "references": [
            ("Bitbucket Cloud: Set repository privacy and forking options", "https://support.atlassian.com/bitbucket-cloud/docs/set-repository-privacy-and-forking-options/"),
        ]},
    "branch-restrictions": {
        "severity": "manual", "title": "Branch restrictions unreadable (token lacked permission)", "csv_name": None,
        "description": "Branch restriction settings for this repository could not be read with the "
                        "current token/role.",
        "remediation": "Re-check with a token/account that has repository admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "branch-push-unrestricted": {
        "severity": "medium", "title": "No push restriction on the default branch",
        "csv_name": "repositories-without-push-restriction",
        "description": "The default branch has no push restriction configured, so any account with "
                        "write access to the repository can push commits directly to it, bypassing pull "
                        "request review entirely.",
        "remediation": "Add a branch restriction on the default branch (and any release branches) "
                       "limiting push access to a designated maintainers group, under Repository "
                       "settings > Branch restrictions.",
        "references": [
            ("Bitbucket Cloud: Configure a project's branch restrictions", "https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/"),
            ("OpenSSF SCM Best Practices: Default branch should be protected", "https://best.openssf.org/SCM-BestPractices/github/repository/missing_default_branch_protection.html"),
        ]},
    "branch-force-push-allowed": {
        "severity": "medium", "title": "Force-push allowed on the default branch",
        "csv_name": "repositories-allowing-force-push",
        "description": "Force-push is not restricted on the default branch, so its commit history, "
                        "including the audit trail of past changes, can be rewritten by anyone with "
                        "write access.",
        "remediation": "Add a branch restriction blocking force-push on the default branch, limited to "
                       "a small break-glass group if an exception is ever genuinely needed.",
        "references": [
            ("Bitbucket Cloud: Configure a project's branch restrictions", "https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/"),
        ]},
    "branch-delete-allowed": {
        "severity": "low", "title": "Default branch deletion allowed",
        "csv_name": "repositories-allowing-branch-deletion",
        "description": "The default branch itself is not protected from deletion.",
        "remediation": "Add a branch restriction blocking deletion of the default branch.",
        "references": [
            ("Bitbucket Cloud: Configure a project's branch restrictions", "https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/"),
        ]},
    "branch-no-required-approvals": {
        "severity": "medium", "title": "No required pull request approvals",
        "csv_name": "repositories-without-required-approvals",
        "description": "There is no minimum-approvals merge check configured, so a pull request into "
                        "the default branch can be merged with zero independent review.",
        "remediation": "Set a minimum number of required approvals (at least 1, more for sensitive "
                       "repositories) under Repository settings > Branch restrictions > Merge checks.",
        "references": [
            ("Bitbucket Cloud: Suggest or require checks before a merge", "https://support.atlassian.com/bitbucket-cloud/docs/suggest-or-require-checks-before-a-merge/"),
        ]},
    "no-default-reviewers": {
        "severity": "low", "title": "No default reviewers configured",
        "csv_name": "repositories-without-default-reviewers",
        "description": "No default reviewers are configured for this repository, so there's no "
                        "specific, accountable reviewer attached to incoming pull requests.",
        "remediation": "Add appropriate default reviewers under Repository settings > Default reviewers.",
        "references": [
            ("Bitbucket Cloud: Add default reviewers to a project", "https://support.atlassian.com/bitbucket-cloud/docs/add-default-reviewers-to-a-project/"),
        ]},
    "default-reviewers-configured": {
        "severity": "info", "title": "Default reviewers configured", "csv_name": None,
        "description": "This repository has default reviewers configured, unlike most of the "
                        "workspace. Noted as a positive exception.",
        "remediation": "None needed.",
        "references": [],
    },
    "default-reviewers-unreadable": {
        "severity": "manual", "title": "Default reviewers unreadable (token lacked permission)", "csv_name": None,
        "description": "Default reviewer settings for this repository could not be read with the "
                        "current token/role.",
        "remediation": "Re-check with a token/account that has repository admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "webhook-insecure-scheme": {
        "severity": "medium", "title": "Webhook uses plain HTTP",
        "csv_name": "webhooks-using-http",
        "description": "A webhook delivers its payload over plain HTTP rather than HTTPS, so the "
                        "payload travels unencrypted and can be intercepted or tampered with in transit.",
        "remediation": "Update the webhook URL to use HTTPS, and confirm the receiving endpoint "
                       "actually enforces TLS rather than merely accepting it.",
        "references": [
            ("Bitbucket Cloud: Manage webhooks", "https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/"),
        ]},
    "webhook-internal-target": {
        "severity": "high", "title": "Webhook targets an internal/private address",
        "csv_name": "webhooks-targeting-internal-addresses",
        "description": "A webhook is configured to deliver to what looks like an internal or private "
                        "network address. If this URL is ever influenced by user input elsewhere in the "
                        "system, it's a server-side request forgery (SSRF) pivot into infrastructure "
                        "that shouldn't be reachable from the internet.",
        "remediation": "Confirm the destination is intentional. Remove it if it isn't meant to be "
                       "reachable from Bitbucket's infrastructure; if it must point internally, "
                       "restrict what that internal endpoint accepts and from where.",
        "references": [
            ("OWASP Server-Side Request Forgery Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
            ("OWASP Top 10:2021 A10 - Server-Side Request Forgery", "https://owasp.org/Top10/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"),
        ]},
    "webhook-metadata-target": {
        "severity": "critical", "title": "Webhook targets the cloud metadata address",
        "csv_name": "webhooks-targeting-metadata-address",
        "description": "A webhook is configured to deliver to the cloud provider's instance metadata "
                        "address (169.254.169.254). This is the standard SSRF-to-credential-theft path: "
                        "the metadata service commonly serves IAM/role credentials to anything that can "
                        "reach it.",
        "remediation": "Remove this webhook destination immediately and treat any credentials "
                       "reachable via that cloud instance's metadata service as potentially compromised. "
                       "If a legitimate automation relies on this, re-route it so Bitbucket never has a "
                       "reason to call that address.",
        "references": [
            ("OWASP Server-Side Request Forgery Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
            ("AWS: Configure the Instance Metadata Service options", "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html"),
        ]},
    "deploy-keys-present": {
        "severity": "info", "title": "Deploy key(s) present",
        "csv_name": "repositories-with-deploy-keys",
        "description": "One or more deploy keys exist on this repository. Not a misconfiguration by "
                        "itself, but each one is a standing, non-expiring credential.",
        "remediation": "Confirm every listed deploy key is still in active use and read-only where "
                       "write access isn't genuinely required; remove any that aren't.",
        "references": [
            ("Bitbucket Cloud: Difference between repository, project and workspace access keys", "https://support.atlassian.com/bitbucket-cloud/kb/difference-between-repository-project-and-workspace-access-keys/"),
        ]},
    "access-tokens-confirmed-empty": {
        "severity": "info", "title": "No repository access tokens configured", "csv_name": None,
        "description": "Checked via each repository's Access tokens admin page directly, since "
                        "there's no REST API for this (confirmed, no workaround, see Atlassian's "
                        "open request BCLOUD-23192). Access tokens are a standing, non-personal "
                        "credential type. No tokens were present on this repository.",
        "remediation": "None needed. Revisit if access tokens are introduced later.",
        "references": [
            ("Bitbucket Cloud: Using access tokens for a repository", "https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/"),
        ],
    },
    "access-tokens-needs-review": {
        "severity": "manual", "title": "Repository access tokens page did not match the confirmed-empty state", "csv_name": None,
        "description": "This repository's Access tokens admin page didn't match the confirmed-empty "
                        "pattern seen elsewhere in the workspace, which most likely means one or more "
                        "tokens are actually configured. Not parsed automatically, confirm directly "
                        "from the attached screenshot or by visiting the page.",
        "remediation": "Review every listed token's scope and expiry; revoke anything stale, "
                       "overbroad, or no longer in use.",
        "references": [
            ("Bitbucket Cloud: Using access tokens for a repository", "https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/"),
        ],
    },
    "project-access-tokens-confirmed-empty": {
        "severity": "info", "title": "No project access tokens configured", "csv_name": None,
        "description": "Checked via the project's Access tokens settings page directly, since "
                        "there's no REST API for this (confirmed, no workaround, see Atlassian's "
                        "open request BCLOUD-23192). A project access token scopes access to every "
                        "repository in the project, broader than a single repository token. No "
                        "tokens were present on this project.",
        "remediation": "None needed. Revisit if project access tokens are introduced later.",
        "references": [
            ("Bitbucket Cloud: Using access tokens for a project", "https://support.atlassian.com/bitbucket-cloud/docs/using-project-access-tokens/"),
        ],
    },
    "project-access-tokens-needs-review": {
        "severity": "manual", "title": "Project access tokens page did not match the confirmed-empty state", "csv_name": None,
        "description": "This project's Access tokens settings page didn't match the confirmed-empty "
                        "pattern seen elsewhere, which most likely means one or more tokens are "
                        "actually configured. A project access token scopes access to every "
                        "repository in the project, so this is worth prioritising over a repository-"
                        "level equivalent. Not parsed automatically, confirm directly from the "
                        "attached screenshot or by visiting the page.",
        "remediation": "Review every listed token's scope and expiry; revoke anything stale, "
                       "overbroad, or no longer in use.",
        "references": [
            ("Bitbucket Cloud: Using access tokens for a project", "https://support.atlassian.com/bitbucket-cloud/docs/using-project-access-tokens/"),
        ],
    },
    "project-deploy-keys-present": {
        "severity": "info", "title": "Project-level access key(s) present",
        "csv_name": "projects-with-deploy-keys",
        "description": "One or more access keys exist at the project level, which grants access "
                        "to every repository in the project, broader than a single repository's "
                        "deploy key. Not a misconfiguration by itself, but each one is a standing, "
                        "non-expiring credential.",
        "remediation": "Confirm every listed access key is still in active use and read-only where "
                       "write access isn't genuinely required; remove any that aren't.",
        "references": [
            ("Bitbucket Cloud: Difference between repository, project and workspace access keys", "https://support.atlassian.com/bitbucket-cloud/kb/difference-between-repository-project-and-workspace-access-keys/"),
        ]},
    "project-deploy-keys-unreadable": {
        "severity": "manual", "title": "Project-level access keys unreadable (token lacked permission)", "csv_name": None,
        "description": "Access keys for this project could not be read with the current token/role.",
        "remediation": "Re-check with a token/account that has project admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "workspace-ssh-keys-confirmed-empty": {
        "severity": "info", "title": "No workspace SSH keys configured", "csv_name": None,
        "description": "Checked via the workspace's SSH keys settings page directly, since there's "
                        "no REST API for this (confirmed, no workaround). A workspace-level SSH key "
                        "grants push access without a password across the whole workspace. No keys "
                        "were present.",
        "remediation": "None needed. Revisit if an SSH key is added later.",
        "references": [
            ("Bitbucket Cloud: Set up personal SSH keys", "https://support.atlassian.com/bitbucket-cloud/docs/set-up-personal-ssh-keys-on-windows/"),
        ],
    },
    "workspace-ssh-keys-needs-review": {
        "severity": "manual", "title": "Workspace SSH keys page did not match the confirmed-empty state", "csv_name": None,
        "description": "The workspace's SSH keys settings page didn't match the confirmed-empty "
                        "state, which most likely means one or more SSH keys are configured. Not "
                        "parsed automatically, confirm directly from the attached screenshot or by "
                        "visiting the page.",
        "remediation": "Review every listed key; remove any no longer in use.",
        "references": [],
    },
    "admin-page-blocked": {
        "severity": "info", "title": "Admin-only page correctly blocked", "csv_name": None,
        "description": "This account was denied access to an admin-only settings page it "
                        "shouldn't be able to reach, confirming the permission boundary holds "
                        "from this account's level.",
        "remediation": "None needed.",
        "references": [],
    },
    "admin-page-accessible": {
        "severity": "high", "title": "Admin-only page did not show a clear access-denied signal",
        "csv_name": None,
        "description": "This account loaded an admin-only settings page without a clear "
                        "redirect or denial message. This may mean the account can actually see "
                        "settings it shouldn't have access to, a least-privilege failure, or it "
                        "may just be a page this conservative check doesn't recognise. Confirm "
                        "directly from the attached screenshot.",
        "remediation": "If the account genuinely has access to this page, correct its "
                       "permission level; if the screenshot shows a denial that this check "
                       "simply didn't recognise, no action is needed.",
        "references": [],
    },
    "deploy-keys-unreadable": {
        "severity": "manual", "title": "Deploy keys unreadable (token lacked permission)", "csv_name": None,
        "description": "Deploy keys for this repository could not be read with the current token/role.",
        "remediation": "Re-check with a token/account that has repository admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "webhooks-unreadable": {
        "severity": "manual", "title": "Webhooks unreadable (token lacked permission)", "csv_name": None,
        "description": "Webhook configuration for this repository could not be read with the current "
                        "token/role.",
        "remediation": "Re-check with a token/account that has repository admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "pipelines-unreadable": {
        "severity": "manual", "title": "Pipelines config unreadable (token lacked permission)", "csv_name": None,
        "description": "Pipelines configuration and variables for this repository could not be read "
                        "with the current token/role.",
        "remediation": "Re-check with a token/account that has repository admin permission, or verify "
                       "manually via the Bitbucket UI.",
        "references": [],
    },
    "pipelines-var-not-secured": {
        "severity": "high", "title": "Unsecured sensitive pipeline variable",
        "csv_name": "unsecured-pipeline-variables",
        "description": "A Bitbucket Pipelines variable whose name looks like it holds a secret (token, "
                        "key, password, credential) is not marked 'secured', meaning its value is "
                        "printed in plaintext in build logs rather than masked.",
        "remediation": "Edit the variable under Repository settings > Repository variables and enable "
                       "'Secured'. Also check whether it's scoped at workspace level when it's only used "
                       "by one repository, and narrow it if so.",
        "references": [
            ("Atlassian: Recommended practices for managing secret data in Bitbucket Pipelines", "https://support.atlassian.com/bitbucket-cloud/kb/recommended-practices-for-managing-secret-data-in-bitbucket-pipelines/"),
        ]},
    "missing-security-headers": {
        "severity": "info", "title": "Missing HTTP security header", "csv_name": None,
        "description": "One or more standard HTTP security headers (HSTS, CSP, X-Frame-Options, "
                        "X-Content-Type-Options) were not present on this response.",
        "remediation": "This is on Atlassian-managed infrastructure (bitbucket.org / api.bitbucket.org), "
                       "not something the client's workspace configuration controls. Included for "
                       "completeness, no client-side remediation applies.",
        "references": [],
    },
    "permissive-cors": {
        "severity": "low", "title": "Wildcarded CORS policy", "csv_name": None,
        "description": "The Access-Control-Allow-Origin response header is wildcarded (*).",
        "remediation": "Atlassian-managed infrastructure, no workspace-level remediation applies.",
        "references": [],
    },
    "server-header-disclosure": {
        "severity": "info", "title": "Server header discloses infrastructure", "csv_name": None,
        "description": "The Server response header discloses infrastructure details.",
        "remediation": "Informational only, and on Atlassian-managed infrastructure. No action needed.",
        "references": [],
    },
    "manual-ip-allowlist": {
        "severity": "manual", "title": "IP allowlisting not reviewed", "csv_name": None,
        "description": "Bitbucket Cloud can restrict access to private workspace content to an "
                        "approved list of IP addresses (Premium plan). There's no read API for this "
                        "setting, so it wasn't checked automatically.",
        "remediation": "Review whether 'Restrict access to certain IP addresses' is enabled and "
                       "correctly scoped under Workspace settings > Security > Access controls.",
        "references": [
            ("Bitbucket Cloud: Control access to your private content", "https://support.atlassian.com/bitbucket-cloud/docs/control-access-to-your-private-content/"),
        ]},
    "manual-oauth-consumers": {
        "severity": "manual", "title": "OAuth consumers not reviewed", "csv_name": None,
        "description": "Registered OAuth consumers act on behalf of users or the workspace with "
                        "whatever scopes were granted at setup. There's no API to list these.",
        "remediation": "Review each OAuth consumer's granted scopes and callback URL under Workspace "
                       "settings > Apps and features > OAuth consumers, removing any unused ones.",
        "references": [
            ("Atlassian developer docs: OAuth consumers", "https://developer.atlassian.com/cloud/bitbucket/modules/oauth-consumer/"),
        ]},
    "manual-marketplace-apps": {
        "severity": "manual", "title": "Marketplace app installs not reviewed", "csv_name": None,
        "description": "Installed Marketplace/Connect/Forge apps can request broad scopes against "
                        "workspace repositories and data. There's no API to list these or who can "
                        "install new ones.",
        "remediation": "Review installed apps and restrict who can install new ones to workspace "
                       "admins, under Workspace settings > Apps and features.",
        "references": [
            ("Bitbucket Cloud apps overview", "https://support.atlassian.com/bitbucket-cloud/docs/bitbucket-cloud-apps-overview/"),
        ]},
    "manual-access-tokens": {
        "severity": "manual", "title": "Access token inventory not reviewed", "csv_name": None,
        "description": "Repository/project/workspace access tokens are standing, non-personal "
                        "credentials. The API can't list existing tokens' scopes or expiry.",
        "remediation": "Review every access token's scope and expiry under its Repository/Project/"
                       "Workspace settings page, removing anything unused or over-scoped.",
        "references": [
            ("Bitbucket Cloud: Workspace access token permissions", "https://support.atlassian.com/bitbucket-cloud/docs/workspace-access-token-permissions/"),
        ]},
    "manual-app-passwords": {
        "severity": "manual", "title": "Personal app passwords not reviewed", "csv_name": None,
        "description": "Legacy App Passwords are a per-user credential type Atlassian has been "
                        "deprecating in favor of scoped API tokens. This is a per-user account "
                        "setting, not something a workspace-level token can list.",
        "remediation": "Confirm no integration still relies on a legacy App Password, and migrate "
                       "any that do to a scoped API token.",
        "references": [
            ("Atlassian: Bitbucket Cloud transitions to API tokens", "https://www.atlassian.com/blog/bitbucket/bitbucket-cloud-transitions-to-api-tokens-enhancing-security-with-app-password-deprecation"),
        ]},
    "manual-audit-log": {
        "severity": "manual", "title": "Workspace audit log not reviewed", "csv_name": None,
        "description": "The workspace audit log tracks permission and configuration changes "
                        "(180-day retention without Atlassian Guard) but isn't exposed via the API.",
        "remediation": "Review the audit log under Workspace settings > Security > Audit log for "
                       "unexpected changes during the engagement window.",
        "references": [
            ("Bitbucket Cloud audit log events", "https://support.atlassian.com/bitbucket-cloud/kb/bitbucket-cloud-audit-log-events/"),
        ]},
    "org-sso-2fa": {
        "severity": "out-of-scope", "title": "Org-level SSO/2FA enforcement not checked", "csv_name": None,
        "description": "Enforced SSO and two-step verification are configured at the Atlassian "
                        "organization level (admin.atlassian.com), not in Bitbucket workspace settings.",
        "remediation": "Confirm with the client's Atlassian organization admin whether SSO/2FA is "
                       "enforced. Requires admin.atlassian.com access outside this engagement's scope.",
        "references": [
            ("Atlassian: Authentication policy settings", "https://support.atlassian.com/security-and-access-policies/docs/authentication-policy-settings-for-your-organizations/"),
        ]},
    "org-saml-idp": {
        "severity": "out-of-scope", "title": "SAML IdP configuration not checked", "csv_name": None,
        "description": "SAML identity provider configuration (cert validation, SP- vs IdP-initiated, "
                        "default group assignment) lives at the Atlassian organization level.",
        "remediation": "Confirm with the client's Atlassian organization admin that SAML IdP "
                       "configuration is correct. Requires admin.atlassian.com access outside this "
                       "engagement's scope.",
        "references": [
            ("Atlassian: Authentication policy settings", "https://support.atlassian.com/security-and-access-policies/docs/authentication-policy-settings-for-your-organizations/"),
        ]},
}


_DEFAULT_CHECK_META = {
    "title": None, "csv_name": None, "description": "", "remediation": "", "references": [],
}


def _check_meta(check):
    meta = CHECK_REGISTRY.get(check)
    if meta is None:
        return {**_DEFAULT_CHECK_META, "title": check}
    return {**_DEFAULT_CHECK_META, **meta}


def announce(f):
    if not LIVE_ANNOUNCE_ENABLED or f.severity not in LIVE_SEVERITIES:
        return
    style, sev_label = SEVERITY_STYLE[f.severity]
    meta = _check_meta(f.check)
    sys.stderr.write(f"\n{paint(f'● Found {sev_label} finding', '1;' + style)}\n")
    sys.stderr.write(f"   {label('Check:')}       {meta['title']}\n")
    sys.stderr.write(f"   {label('Affected:')}    {f.scope}\n")
    sys.stderr.write(f"   {label('Detail:')}      {f.summary}\n")
    if f.evidence:
        sys.stderr.write(f"   {label('Evidence:')}    {_format_evidence_text(f.evidence)}\n")
        snippet = _format_code_snippet(f.evidence)
        if snippet:
            for snippet_line in snippet.splitlines():
                sys.stderr.write(f"      {snippet_line}\n")
    if meta["remediation"]:
        sys.stderr.write(f"   {label('Remediation:')} {meta['remediation']}\n")
    for title, url in meta["references"]:
        sys.stderr.write(f"   {label('Reference:')}  {title}: {url}\n")
    sys.stderr.write("\n")


def _format_evidence_text(evidence):
    """Secret findings carry commit metadata as JSON evidence. Render it as a
    readable line for the terminal/Markdown. Anything else (plain text, like
    a branch name) just passes through unchanged."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return evidence
    if not isinstance(meta, dict) or not (meta.get("commit") or meta.get("screenshot")):
        return evidence
    parts = []
    for key in ("matched", "author", "commit", "date", "validation", "url", "screenshot"):
        if meta.get(key):
            parts.append(f"{key}: {meta[key]}")
    return ", ".join(parts) if parts else evidence


def _format_code_snippet(evidence):
    """The code-context lines fetched for a secret finding, if any, as a
    small indented block for the terminal/Markdown with the actual finding
    line marked. Separate from _format_evidence_text since this one's
    multi-line and the caller needs to know whether there's anything to show."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return ""
    if not isinstance(meta, dict) or not meta.get("code"):
        return ""
    line_no = str(meta.get("line_no", ""))
    code = meta["code"]
    out = []
    for num in sorted(code, key=int):
        marker = ">" if num == line_no else " "
        out.append(f"{marker} {num}: {code[num]}")
    return "\n".join(out)


_MD_LANG_TAGS = {
    "json": "json", "php": "php", "python": "python", "javascript": "javascript",
    "typescript": "typescript", "yaml": "yaml", "shell": "bash", "bash": "bash",
    "go": "go", "ruby": "ruby", "java": "java", "c": "c", "c++": "cpp", "rust": "rust",
}


def _evidence_language(evidence):
    """The language Kingfisher reported for this finding's file, mapped to a
    Markdown fence tag GitHub/Obsidian will syntax-highlight. Empty string
    (plain fence, no highlighting) for 'Unknown' or anything unmapped."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return ""
    if not isinstance(meta, dict):
        return ""
    return _MD_LANG_TAGS.get(str(meta.get("language", "")).lower(), "")


def _md_screenshot_ref(evidence):
    """A Markdown image reference to a screenshot named in evidence. Unlike
    the HTML report, Markdown isn't self-contained, so this links to the
    file on disk rather than embedding it; keep the screenshot alongside
    the report when sharing it."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return ""
    if not isinstance(meta, dict) or not meta.get("screenshot"):
        return ""
    path = meta["screenshot"]
    return f"![screenshot]({path})"


def _strip_scope_prefix(scope):
    """Terminal display only. 'repo:my-repo' -> 'my-repo'."""
    return scope.split(":", 1)[1] if ":" in scope else scope


def link_for_scope(workspace, scope):
    kind, _, ident = scope.partition(":")
    if kind == "repo":
        return f"https://bitbucket.org/{workspace}/{ident}"
    if kind == "project":
        return f"https://bitbucket.org/{workspace}/workspace/projects/{ident}"
    if kind == "snippet":
        return f"https://bitbucket.org/{workspace}/snippets/{ident}"
    if kind == "global":
        return f"https://{ident}/"
    return f"https://bitbucket.org/{workspace}/"


CSV_THRESHOLD = 5  # beyond this many affected resources, write the full list out to a CSV


def write_affected_csv(check, group, workspace, out_dir):
    meta = _check_meta(check)
    csv_name = meta.get("csv_name") or re.sub(r"[^a-z0-9]+", "-", check.lower()).strip("-")
    path = Path(out_dir) / f"{csv_name}.csv"
    references = "; ".join(f"{title} ({url})" for title, url in meta["references"])
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        # Columns aimed at being usable straight in a pentest report, not just
        # a dump of repo names: what it is, how bad, how to fix it, and where
        # to read more, alongside the actual resource and a link to it.
        writer.writerow(["resource", "link", "finding", "risk", "description", "remediation", "references", "details"])
        for g in sorted(group, key=lambda g: g.scope):
            writer.writerow([
                _strip_scope_prefix(g.scope),
                link_for_scope(workspace, g.scope),
                meta["title"],
                g.severity.upper(),
                meta["description"],
                meta["remediation"],
                references,
                g.evidence,
            ])
    return path


def print_grouped_findings(result, csv_paths=None):
    csv_paths = csv_paths or {}
    by_sev = {s: [f for f in result.findings if f.severity == s] for s in SEVERITY_ORDER}
    # distinct finding types, not raw per-repo count: 87 repos missing the same
    # push restriction is one finding, not 87
    group_counts = {s: len(group_findings(by_sev[s])) for s in SEVERITY_ORDER}
    total_findings = sum(group_counts.values())
    rule = "─" * 64

    sys.stderr.write(f"\n{rule}\n")
    sys.stderr.write(f" RESULTS for {result.workspace} ({result.role})\n")
    sys.stderr.write(f"{rule}\n")

    for sev in SEVERITY_ORDER:
        items = by_sev[sev]
        if not items:
            continue
        style, sev_label = SEVERITY_STYLE[sev]
        groups = group_findings(items)
        plural = "" if len(groups) == 1 else "s"
        sys.stderr.write(f"\n{paint(f'● {sev_label}', '1;' + style)} "
                         f"{paint(f'({len(groups)} finding{plural})', LABEL_COLOR)}\n")

        for (check, summary), group in groups.items():
            meta = _check_meta(check)
            scopes = sorted({g.scope for g in group})
            sys.stderr.write(f"\n  {paint('●', style)} {paint(meta['title'], '1')}\n")
            sys.stderr.write(f"    {label('Detail:')}      {summary}\n")
            if len(scopes) == 1:
                sys.stderr.write(f"    {label('Affected:')}    {_strip_scope_prefix(scopes[0])}\n")
            else:
                shown = [_strip_scope_prefix(s) for s in scopes[:5]]
                extra = len(scopes) - len(shown)
                tail = f", +{extra} more" if extra else ""
                sys.stderr.write(f"    {label('Affected:')}    {len(scopes)} repositories: {', '.join(shown)}{tail}\n")
            if group[0].evidence:
                sys.stderr.write(f"    {label('Evidence:')}    {_format_evidence_text(group[0].evidence)}\n")
                snippet = _format_code_snippet(group[0].evidence)
                if snippet:
                    for snippet_line in snippet.splitlines():
                        sys.stderr.write(f"      {snippet_line}\n")
            if check in csv_paths:
                sys.stderr.write(f"    {label('Full list:')}   {csv_paths[check].name}\n")
            if meta["remediation"]:
                sys.stderr.write(f"    {label('Remediation:')} {meta['remediation']}\n")
            for title, url in meta["references"]:
                sys.stderr.write(f"    {label('Reference:')}   {title}: {url}\n")

    sys.stderr.write(f"\n{rule}\n")
    totals = "  ".join(
        paint(f"● {SEVERITY_STYLE[sev][1]}: {group_counts[sev]}", SEVERITY_STYLE[sev][0])
        for sev in SEVERITY_ORDER if group_counts[sev]
    )
    sys.stderr.write(f" TOTAL: {total_findings} distinct finding{'s' if total_findings != 1 else ''}    {totals}\n")
    sys.stderr.write(f"{rule}\n")


@dataclass
class Finding:
    check: str
    severity: str  # critical | high | medium | low | info | manual
    scope: str  # e.g. "repo:my-repo" / "workspace" / "global"
    summary: str
    evidence: str = ""


@dataclass
class RunResult:
    workspace: str
    role: str
    started_at: str
    raw: dict = field(default_factory=dict)  # scope -> endpoint -> status_code (for compare mode)
    findings: list = field(default_factory=list)
    interrupted: bool = False


def group_findings(findings):
    """Group findings that share a check + summary (the common case: the same
    misconfiguration found on many repos) into one group, so a workspace with 47
    repos missing the same control renders as one line instead of 47."""
    groups = {}
    for f in findings:
        groups.setdefault((f.check, f.summary), []).append(f)
    return groups


def format_scope_list(group, cap=10):
    scopes = [g.scope for g in group]
    shown = scopes[:cap]
    extra = len(scopes) - len(shown)
    return ", ".join(shown) + (f", ...and {extra} more" if extra else "")


class BitbucketClient:
    def __init__(self, token, email=None):
        self.session = requests.Session()
        if email:
            self.session.auth = (email, token)
        else:
            self.session.headers["Authorization"] = f"Bearer {token}"
        self.session.headers["Accept"] = "application/json"
        self.last_headers = {}

    def get(self, url):
        if not url.startswith("http"):
            url = urljoin(API_BASE, url)
        for attempt in range(5):
            resp = self.session.get(url, timeout=30)
            self.last_headers = dict(resp.headers)
            if resp.status_code == 429:
                wait = int(resp.headers.get("Retry-After", "5"))
                time.sleep(min(wait, 30))
                continue
            return resp
        return resp

    def get_paginated(self, url):
        items = []
        while url:
            resp = self.get(url)
            if resp.status_code != 200:
                return items, resp
            body = resp.json()
            items.extend(body.get("values", []))
            url = body.get("next")
        return items, resp


def add(result: RunResult, check, scope, summary, evidence="", severity=None):
    if severity is None:
        severity = CHECK_REGISTRY[check]["severity"]
    f = Finding(check, severity, scope, summary, evidence)
    result.findings.append(f)
    announce(f)


def record_raw(result: RunResult, scope, endpoint, status_code):
    result.raw.setdefault(scope, {})[endpoint] = status_code


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_workspace(client, result, workspace):
    resp = client.get(f"workspaces/{workspace}")
    record_raw(result, "workspace", "GET /workspaces/{ws}", resp.status_code)
    if resp.status_code != 200:
        add(result, "workspace-fetch", "workspace",
            f"Could not fetch workspace (HTTP {resp.status_code}), check token scope.")
        return
    body = resp.json()
    if not body.get("is_private", True):
        add(result, "workspace-visibility", "workspace",
            "Workspace is not marked private.", json.dumps(body.get("slug")))

    resp = client.get(f"workspaces/{workspace}/permissions")
    record_raw(result, "workspace", "GET /workspaces/{ws}/permissions", resp.status_code)
    if resp.status_code == 200:
        perms, _ = client.get_paginated(f"workspaces/{workspace}/permissions")
        owners = [p for p in perms if p.get("permission") == "owner"]
        add(result, "workspace-permissions", "workspace",
            f"{len(perms)} workspace members; {len(owners)} with Owner permission.",
            json.dumps([p.get("user", {}).get("nickname") for p in owners]))
    elif resp.status_code == 403:
        add(result, "workspace-permissions", "workspace",
            "Token could not list workspace permissions (expected under standard-user role).",
            severity="manual")


def check_snippets(client, result, workspace):
    snippets, resp = client.get_paginated(f"snippets/{workspace}")
    record_raw(result, "workspace", "GET /snippets/{ws}", resp.status_code)
    if resp.status_code == 403:
        add(result, "snippet-public", "workspace",
            "Token lacked permission to list workspace snippets.", severity="manual")
        return
    for snip in snippets:
        if not snip.get("is_private", True):
            snip_id = snip.get("id") or snip.get("title", "unknown")
            add(result, "snippet-public", f"snippet:{snip_id}",
                f"Snippet '{snip.get('title', snip_id)}' is public, readable by anyone "
                "on the internet, including anonymous users, and (if workspace-owned) "
                "editable by any workspace member.")


def check_projects(client, result, workspace):
    projects, resp = client.get_paginated(f"workspaces/{workspace}/projects")
    record_raw(result, "workspace", "GET /workspaces/{ws}/projects", resp.status_code)
    for proj in projects:
        key = proj.get("key")
        if not proj.get("is_private", True):
            add(result, "project-visibility", f"project:{key}",
                "Project is not marked private.")
    return projects


def check_project_deploy_keys(client, result, workspace, project_key):
    keys, resp = client.get_paginated(f"workspaces/{workspace}/projects/{project_key}/deploy-keys")
    record_raw(result, f"project:{project_key}", "GET .../projects/{key}/deploy-keys", resp.status_code)
    if resp.status_code == 403:
        add(result, "project-deploy-keys-unreadable", f"project:{project_key}",
            "Token lacked permission to read project-level access keys.")
        return
    if keys:
        add(result, "project-deploy-keys-present", f"project:{project_key}",
            "Project-level access key(s) present. Confirm still in use and least-privilege "
            "(read-only).",
            f"{len(keys)} key(s): {json.dumps([k.get('label') for k in keys])}")


def check_repo_mainbranch_protection(client, result, workspace, repo_slug, mainbranch):
    restrictions, resp = client.get_paginated(
        f"repositories/{workspace}/{repo_slug}/branch-restrictions")
    record_raw(result, f"repo:{repo_slug}", "GET .../branch-restrictions", resp.status_code)
    if resp.status_code == 403:
        add(result, "branch-restrictions", f"repo:{repo_slug}",
            "Token lacked permission to read branch restrictions.")
        return

    kinds_present = {r.get("kind") for r in restrictions
                     if _restriction_applies_to_mainbranch(r, mainbranch)}

    # branch name goes in evidence, not the summary, so repos on different
    # default branches still group as the same finding
    if "push" not in kinds_present and "restrict_merges" not in kinds_present:
        add(result, "branch-push-unrestricted", f"repo:{repo_slug}",
            "No push restriction on the default branch. Anyone with write access can "
            "push directly, bypassing code review entirely.", mainbranch)

    if "force" not in kinds_present:
        add(result, "branch-force-push-allowed", f"repo:{repo_slug}",
            "Force-push is not restricted on the default branch. History on this branch, "
            "including the audit trail of past commits, can be rewritten.", mainbranch)

    if "delete" not in kinds_present:
        add(result, "branch-delete-allowed", f"repo:{repo_slug}",
            "Branch deletion is not restricted on the default branch.", mainbranch)

    if "require_approvals_to_merge" not in kinds_present:
        add(result, "branch-no-required-approvals", f"repo:{repo_slug}",
            "No required-approvals merge check on the default branch. A pull request can "
            "merge with zero independent review.", mainbranch)


def _restriction_applies_to_mainbranch(restriction, mainbranch):
    pattern = restriction.get("pattern") or restriction.get("branch_match_kind")
    # Bitbucket returns either an explicit pattern or a match-kind of "branching_model"/"glob".
    # Conservative: treat restrictions with no pattern (workspace/repo-wide) or an exact/glob
    # match against the default branch name as applicable.
    if not restriction.get("pattern"):
        return True
    return restriction["pattern"] in (mainbranch, "*", f"{mainbranch}")


def check_default_reviewers(client, result, workspace, repo_slug):
    reviewers, resp = client.get_paginated(
        f"repositories/{workspace}/{repo_slug}/default-reviewers")
    record_raw(result, f"repo:{repo_slug}", "GET .../default-reviewers", resp.status_code)
    if resp.status_code == 403:
        add(result, "default-reviewers-unreadable", f"repo:{repo_slug}",
            "Token lacked permission to read default reviewers.")
        return
    if resp.status_code == 200 and not reviewers:
        add(result, "no-default-reviewers", f"repo:{repo_slug}",
            "No default reviewers configured.")


def check_webhooks(client, result, workspace, repo_slug):
    hooks, resp = client.get_paginated(f"repositories/{workspace}/{repo_slug}/hooks")
    record_raw(result, f"repo:{repo_slug}", "GET .../hooks", resp.status_code)
    if resp.status_code == 403:
        add(result, "webhooks-unreadable", f"repo:{repo_slug}",
            "Token lacked permission to read webhooks.")
        return
    for hook in hooks:
        url = hook.get("url", "")
        if url.startswith("http://"):
            add(result, "webhook-insecure-scheme", f"repo:{repo_slug}",
                "Webhook target uses plain HTTP, not HTTPS.", url)
        host_match = re.search(r"https?://([^/:]+)", url)
        if host_match and PRIVATE_IP_RE.match(host_match.group(1)):
            add(result, "webhook-internal-target", f"repo:{repo_slug}",
                "Webhook targets what looks like an internal/private address. Possible "
                "SSRF pivot if this URL is ever user-influenced.", url)
        if host_match and host_match.group(1) == "169.254.169.254":
            add(result, "webhook-metadata-target", f"repo:{repo_slug}",
                "Webhook targets the cloud metadata address.", url)


def check_deploy_keys(client, result, workspace, repo_slug):
    keys, resp = client.get_paginated(f"repositories/{workspace}/{repo_slug}/deploy-keys")
    record_raw(result, f"repo:{repo_slug}", "GET .../deploy-keys", resp.status_code)
    if resp.status_code == 403:
        add(result, "deploy-keys-unreadable", f"repo:{repo_slug}",
            "Token lacked permission to read deploy keys.")
        return
    if keys:
        add(result, "deploy-keys-present", f"repo:{repo_slug}",
            "Deploy key(s) present. Confirm still in use and least-privilege (read-only).",
            f"{len(keys)} key(s): {json.dumps([k.get('label') for k in keys])}")


def check_pipelines(client, result, workspace, repo_slug):
    resp = client.get(f"repositories/{workspace}/{repo_slug}/pipelines_config")
    record_raw(result, f"repo:{repo_slug}", "GET .../pipelines_config", resp.status_code)
    if resp.status_code == 403:
        add(result, "pipelines-unreadable", f"repo:{repo_slug}",
            "Token lacked permission to read pipelines configuration.")
        return
    if resp.status_code != 200:
        return
    enabled = resp.json().get("enabled", False)
    if not enabled:
        return
    variables, vresp = client.get_paginated(
        f"repositories/{workspace}/{repo_slug}/pipelines_config/variables")
    record_raw(result, f"repo:{repo_slug}", "GET .../pipelines_config/variables", vresp.status_code)
    if vresp.status_code == 403:
        add(result, "pipelines-unreadable", f"repo:{repo_slug}",
            "Token lacked permission to read pipeline variables.")
        return
    for var in variables:
        name = var.get("key", "")
        if SENSITIVE_VAR_NAME_RE.search(name) and not var.get("secured"):
            add(result, "pipelines-var-not-secured", f"repo:{repo_slug}",
                f"Pipeline variable '{name}' looks sensitive but is not marked 'secured', "
                "so its value prints in plaintext in build logs. This is a name-pattern "
                "match only, confirm manually that it actually holds a secret.")


def check_repo(client, result, workspace, repo):
    slug = repo["slug"]
    mainbranch = (repo.get("mainbranch") or {}).get("name", "main")
    if not repo.get("is_private", True):
        add(result, "repo-visibility", f"repo:{slug}", "Repository is not private.")
    check_repo_mainbranch_protection(client, result, workspace, slug, mainbranch)
    check_default_reviewers(client, result, workspace, slug)
    check_webhooks(client, result, workspace, slug)
    check_deploy_keys(client, result, workspace, slug)
    check_pipelines(client, result, workspace, slug)


def check_global_low_risk_battery(client, result):
    for url, label in [(WEB_BASE, "bitbucket.org"), (API_BASE, "api.bitbucket.org")]:
        resp = client.session.get(url, timeout=30)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        missing = [h for h in
                   ("strict-transport-security", "x-content-type-options", "x-frame-options",
                    "content-security-policy")
                   if h not in headers]
        if missing:
            add(result, "missing-security-headers", f"global:{label}",
                f"Missing headers: {', '.join(missing)} (Atlassian-managed infra, informational only).")
        acao = headers.get("access-control-allow-origin")
        if acao == "*":
            add(result, "permissive-cors", f"global:{label}",
                "Access-Control-Allow-Origin is wildcarded.")
        server_hdr = headers.get("server", "")
        if server_hdr:
            add(result, "server-header-disclosure", f"global:{label}",
                f"Server header: {server_hdr}")


def check_manual_items(result):
    # each check id below has its own title/description/remediation/references
    # in CHECK_REGISTRY, so these show up named in the report, not lumped under
    # one generic "manual verification required" label
    add(result, "manual-ip-allowlist", "global",
        "Check under bitbucket.org/<workspace>/workspace/settings/access-controls (Premium).")
    add(result, "manual-oauth-consumers", "global",
        "Check under Workspace settings > Apps and features > OAuth consumers.")
    add(result, "manual-marketplace-apps", "global",
        "Check under workspace/settings/installed-apps.")
    add(result, "manual-access-tokens", "global",
        "Check under Repository/Project/Workspace settings > Access tokens (Premium).")
    add(result, "manual-app-passwords", "global",
        "Check under bitbucket.org/account/settings/app-passwords (per-user page, requires "
        "that user's own login).")
    add(result, "manual-audit-log", "global",
        "Check under workspace/settings > Security > Audit log (180-day retention without "
        "Atlassian Guard).")

    add(result, "org-sso-2fa", "global",
        "Check under admin.atlassian.com > Security > Authentication policies. No Bitbucket "
        "workspace-level equivalent.")
    add(result, "org-saml-idp", "global",
        "Check under admin.atlassian.com > Security > Identity providers.")


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------

def render_report(result: RunResult, csv_paths=None):
    """Mirrors the terminal: totals line, then a collapsible section per
    severity, open by default for critical/high."""
    csv_paths = csv_paths or {}
    by_sev = {s: [f for f in result.findings if f.severity == s] for s in SEVERITY_ORDER}
    # distinct finding types, not raw per-repo count: 87 repos missing the same
    # control is one finding, not 87
    group_counts = {s: len(group_findings(by_sev[s])) for s in SEVERITY_ORDER}
    total_findings = sum(group_counts.values())

    lines = [
        f"# BitBadger: Bitbucket Cloud configuration audit for {result.workspace} ({result.role})",
        f"_Generated {pretty_ts(result.started_at)} · BitBadger v{VERSION}_",
        "",
    ]
    if result.interrupted:
        lines.append("**Cancelled by user before the sweep finished. This report only covers "
                     "what was collected up to that point, it is not a complete audit.**")
        lines.append("")

    totals = "  ".join(
        f"{SEVERITY_EMOJI[sev]} {SEVERITY_STYLE[sev][1]}: {group_counts[sev]}"
        for sev in SEVERITY_ORDER if group_counts[sev]
    )
    lines.append(f"## Summary")
    lines.append("")
    lines.append(f"**TOTAL: {total_findings} distinct finding{'s' if total_findings != 1 else ''}**  "
                 f"{totals or '_No findings recorded._'}")
    lines.append("")
    lines.append("_Counts are distinct finding types, not raw per-repo instances. See each entry's "
                 "\"Affected\" line for how many resources it actually hits._")
    lines.append("")

    for sev in SEVERITY_ORDER:
        items = by_sev[sev]
        if not items:
            continue
        groups = group_findings(items)
        plural = "" if len(groups) == 1 else "s"
        open_attr = " open" if sev in ("critical", "high") else ""
        lines.append(f"<details{open_attr}>")
        lines.append(f"<summary>{SEVERITY_EMOJI[sev]} {SEVERITY_STYLE[sev][1]} ({len(groups)} finding{plural})</summary>")
        lines.append("")

        for (check, summary), group in groups.items():
            meta = _check_meta(check)
            scopes = sorted({g.scope for g in group})

            lines.append(f"### {meta['title']}")
            lines.append("")
            lines.append(f"**Detail:** {summary}")
            lines.append("")
            if len(scopes) == 1:
                lines.append(f"**Affected:** {_strip_scope_prefix(scopes[0])} "
                             f"([link]({link_for_scope(result.workspace, scopes[0])}))")
            else:
                lines.append(f"**Affected:** {len(scopes)} resources: {format_scope_list(group)}")
            lines.append("")
            if group[0].evidence:
                lines.append(f"**Evidence:** {_format_evidence_text(group[0].evidence)}")
                lines.append("")
                snippet = _format_code_snippet(group[0].evidence)
                if snippet:
                    lines.append(f"```{_evidence_language(group[0].evidence)}")
                    lines.append(snippet)
                    lines.append("```")
                    lines.append("")
                screenshot_ref = _md_screenshot_ref(group[0].evidence)
                if screenshot_ref:
                    lines.append(screenshot_ref)
                    lines.append("")
            if check in csv_paths:
                lines.append(f"**Full list:** `{csv_paths[check].name}`")
                lines.append("")
            if meta["remediation"]:
                lines.append(f"**Remediation:** {meta['remediation']}")
                lines.append("")
            if meta["references"]:
                lines.append("**References:** " + "; ".join(f"[{title}]({url})" for title, url in meta["references"]))
                lines.append("")

        lines.append("</details>")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------
# Built from scratch. The filterable/collapsible/dark-light look is a common
# pattern in security reports, trufflehog3 has one too, but none of this
# HTML/CSS/JS is copied from it. trufflehog3 is GPLv2, and copying its
# template would pull that license onto this file.

def _esc(value):
    return html.escape(str(value), quote=True)


_BADGER_MARK_DARK = (
    '<svg viewBox="0 0 64 64" width="32" height="32" xmlns="http://www.w3.org/2000/svg">'
    '<circle cx="12" cy="10" r="6" fill="#0e100f" stroke="#f1f0ea" stroke-width="2"/>'
    '<circle cx="52" cy="10" r="6" fill="#0e100f" stroke="#f1f0ea" stroke-width="2"/>'
    '<polygon points="32,60 7,30 10,10 32,13 54,10 57,30" fill="#f1f0ea" stroke="#0e100f" stroke-width="3" stroke-linejoin="round"/>'
    '<polygon points="9,18 19,10 30,46 28,52" fill="#0e100f"/>'
    '<polygon points="55,18 45,10 34,46 36,52" fill="#0e100f"/>'
    '<circle cx="18.5" cy="27" r="2.8" fill="#a8ed4d"/>'
    '<circle cx="45.5" cy="27" r="2.8" fill="#a8ed4d"/>'
    '<circle cx="32" cy="54" r="4.5" fill="#0e100f"/>'
    '</svg>'
)

_BADGER_MARK_LIGHT = (
    '<svg viewBox="0 0 64 64" width="32" height="32" xmlns="http://www.w3.org/2000/svg">'
    '<circle cx="12" cy="10" r="6" fill="#0e100f" stroke="#ffffff" stroke-width="2"/>'
    '<circle cx="52" cy="10" r="6" fill="#0e100f" stroke="#ffffff" stroke-width="2"/>'
    '<polygon points="32,60 7,30 10,10 32,13 54,10 57,30" fill="#ffffff" stroke="#0e100f" stroke-width="3" stroke-linejoin="round"/>'
    '<polygon points="9,18 19,10 30,46 28,52" fill="#0e100f"/>'
    '<polygon points="55,18 45,10 34,46 36,52" fill="#0e100f"/>'
    '<circle cx="18.5" cy="27" r="2.8" fill="#4d9d00"/>'
    '<circle cx="45.5" cy="27" r="2.8" fill="#4d9d00"/>'
    '<circle cx="32" cy="54" r="4.5" fill="#0e100f"/>'
    '</svg>'
)

_SEV_CSS_VARS = "\n".join(
    f"      --sev-{sev}: rgb({SEVERITY_STYLE[sev][0].split(';')[-3]}, "
    f"{SEVERITY_STYLE[sev][0].split(';')[-2]}, {SEVERITY_STYLE[sev][0].split(';')[-1]});"
    for sev in SEVERITY_ORDER
)

_HTML_STYLE = """
  <style>
    :root {
      --bg: #0e100f;
      --fg: #f1f0ea;
      --muted: #9a9d9b;
      --card-bg: #17191a;
      --card-bg-alt: #1d2021;
      --border: #2a2d2e;
      --accent: #a8ed4d;
      --tok-com: #6a9955;
      --tok-str: #ce9178;
      --tok-kw: #569cd6;
      --tok-num: #b5cea8;
      --tok-key: #9cdcfe;
      --tok-var: #4fc1ff;
__SEV_VARS__
    }

    [data-theme="light"] {
      --bg: #f1f0ea;
      --fg: #0e100f;
      --muted: #5c5f5c;
      --card-bg: #ffffff;
      --card-bg-alt: #f8f7f2;
      --border: #d8d6cd;
      --accent: #408500;
      --tok-com: #6a8759;
      --tok-str: #a31515;
      --tok-kw: #0000ff;
      --tok-num: #098658;
      --tok-key: #001080;
      --tok-var: #0070c1;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: 'Space Grotesk', ui-sans-serif, system-ui, -apple-system, sans-serif;
      line-height: 1.5;
    }

    code, .mono, .resource-list a, .badge, .field .value {
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    }

    a { color: var(--accent); }

    .layout {
      display: flex;
      align-items: flex-start;
      min-height: 100vh;
    }

    .sidebar {
      width: 280px;
      flex-shrink: 0;
      border-right: 1px solid var(--border);
      padding: 24px 20px;
      position: sticky;
      top: 0;
      height: 100vh;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }

    .sidebar .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .sidebar .wordmark {
      font-size: 1.2rem;
      font-weight: 700;
    }

    .sidebar .wordmark .bit { color: var(--accent); }

    .sidebar .meta {
      color: var(--muted);
      font-size: 0.78rem;
      line-height: 1.6;
    }

    .theme-toggle {
      background: var(--card-bg);
      border: 1px solid var(--border);
      color: var(--fg);
      border-radius: 20px;
      padding: 6px 14px;
      cursor: pointer;
      font-size: 0.8rem;
      align-self: flex-start;
    }

    .banner-interrupted {
      margin: 0 0 4px 0;
      padding: 10px 12px;
      border: 1px solid var(--sev-high);
      border-radius: 6px;
      color: var(--sev-high);
      font-size: 0.82rem;
    }

    .sidebar h4 {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin: 0 0 10px 0;
      font-weight: 600;
    }

    .sidebar input[type=text] {
      width: 100%;
      background: var(--card-bg);
      border: 1px solid var(--border);
      color: var(--fg);
      border-radius: 6px;
      padding: 8px 10px;
      font-family: inherit;
      font-size: 0.85rem;
    }

    .sev-filter-row {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 0.82rem;
      padding: 4px 0;
      cursor: pointer;
    }

    .sev-filter-row input[type=checkbox] {
      accent-color: var(--accent);
      cursor: pointer;
    }

    .sev-filter-row .dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      flex-shrink: 0;
    }

    .sev-filter-row .count {
      margin-left: auto;
      color: var(--muted);
    }

    .btn-plain {
      background: none;
      border: 1px solid var(--border);
      color: var(--muted);
      border-radius: 6px;
      padding: 6px 10px;
      cursor: pointer;
      font-size: 0.8rem;
    }

    .sidebar .btn-row {
      display: flex;
      gap: 8px;
    }

    .sidebar .btn-row .btn-plain { flex: 1; }

    main {
      flex: 1;
      min-width: 0;
      padding: 24px 32px 48px 32px;
    }

    @media (max-width: 820px) {
      .layout { flex-direction: column; }
      .sidebar {
        width: 100%;
        height: auto;
        position: static;
        border-right: none;
        border-bottom: 1px solid var(--border);
      }
    }

    section.sev-section { margin-bottom: 28px; }

    section.sev-section.hidden-sev { display: none; }

    .sev-heading {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      margin-bottom: 10px;
    }

    .sev-heading .dot {
      width: 12px;
      height: 12px;
      border-radius: 50%;
    }

    .sev-heading .count { color: var(--muted); font-weight: 400; }

    details.card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-left: 4px solid var(--card-accent, var(--border));
      border-radius: 6px;
      margin-bottom: 10px;
      padding: 0;
    }

    details.card.card-filtered { display: none; }

    details.card summary {
      list-style: none;
      cursor: pointer;
      padding: 14px 18px;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    details.card summary::-webkit-details-marker { display: none; }

    details.card summary .dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      flex-shrink: 0;
    }

    details.card summary .card-title { font-weight: 600; flex: 1; }

    .badge {
      font-size: 0.7rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 4px;
      color: #0e100f;
    }

    .card-body {
      padding: 0 18px 18px 18px;
      border-top: 1px solid var(--border);
    }

    .field { margin-top: 12px; }

    .field .label {
      color: var(--muted);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      display: block;
      margin-bottom: 4px;
    }

    .resource-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .resource-list li a {
      display: inline-block;
      background: var(--card-bg-alt);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 3px 8px;
      font-size: 0.8rem;
      text-decoration: none;
    }

    .resource-list li a:hover { text-decoration: underline; }

    .resource-list li.extra-resource.hidden { display: none; }

    .csv-note {
      font-size: 0.8rem;
      color: var(--muted);
      margin-top: 6px;
    }

    .git-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      margin-top: 8px;
      font-size: 0.8rem;
      color: var(--muted);
    }

    .matched-secret {
      margin-top: 10px;
      font-size: 0.85rem;
    }

    .matched-secret .label {
      color: var(--muted);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-right: 8px;
    }

    .matched-secret code {
      color: var(--sev-critical);
      word-break: break-all;
    }

    .screenshot-block {
      margin-top: 10px;
    }

    .screenshot-block img {
      max-width: 100%;
      border: 1px solid var(--border);
      border-radius: 6px;
      display: block;
    }

    .git-meta-item {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      text-decoration: none;
      color: var(--muted);
    }

    .git-meta-item[href]:hover { color: var(--accent); }

    .code-block {
      margin-top: 10px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow-x: auto;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.8rem;
    }

    .code-line, .code-line-hit {
      display: flex;
      padding: 2px 10px;
      white-space: pre;
    }

    .code-line-hit {
      background: color-mix(in srgb, var(--sev-critical) 18%, transparent);
      font-weight: 600;
    }

    .code-line-no {
      color: var(--muted);
      width: 3.5em;
      flex-shrink: 0;
      user-select: none;
    }

    .tok-com { color: var(--tok-com); font-style: italic; }
    .tok-str { color: var(--tok-str); }
    .tok-kw { color: var(--tok-kw); }
    .tok-num { color: var(--tok-num); }
    .tok-key { color: var(--tok-key); }
    .tok-var { color: var(--tok-var); }

    footer {
      text-align: center;
      padding: 24px;
      color: var(--muted);
      font-size: 0.8rem;
    }
  </style>
""".replace("__SEV_VARS__", _SEV_CSS_VARS)


_HTML_SCRIPT = """
  <script>
    (function () {
      var root = document.documentElement;
      var saved = localStorage.getItem('bitbadger-theme');
      var preferred = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
      root.setAttribute('data-theme', saved || preferred);

      window.toggleTheme = function () {
        var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        localStorage.setItem('bitbadger-theme', next);
      };

      window.toggleSeverity = function (sev, checkbox) {
        var section = document.querySelector('section[data-sev="' + sev + '"]');
        if (section) section.classList.toggle('hidden-sev', !checkbox.checked);
      };

      window.expandAll = function (open) {
        document.querySelectorAll('details.card').forEach(function (d) { d.open = open; });
      };

      window.showMore = function (id, btn) {
        document.querySelectorAll('#' + id + ' .extra-resource').forEach(function (li) {
          li.classList.remove('hidden');
        });
        btn.remove();
      };

      window.copyText = function (text, btn) {
        navigator.clipboard.writeText(text).then(function () {
          var original = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = original; }, 1200);
        });
      };

      window.filterCards = function (query) {
        query = query.toLowerCase();
        document.querySelectorAll('details.card').forEach(function (card) {
          var hay = card.getAttribute('data-search') || '';
          card.classList.toggle('card-filtered', query !== '' && hay.indexOf(query) === -1);
        });
      };
    })();
  </script>
"""


def _html_git_meta_row(evidence):
    """Secret findings (from the Kingfisher module) carry commit metadata as a
    JSON evidence string. Render it as a small icon row. Anything else just
    fails the JSON parse and renders nothing, which is fine."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return ""
    if not isinstance(meta, dict) or "commit" not in meta:
        return ""
    matched_row = ""
    if meta.get("matched"):
        matched_row = (f'<div class="matched-secret"><span class="label">Matched</span>'
                       f'<code>{_esc(meta["matched"])}</code></div>')
    parts = []
    if meta.get("author"):
        parts.append(f'<span class="git-meta-item">&#128100; {_esc(meta["author"])}</span>')
    if meta.get("commit"):
        parts.append(f'<span class="git-meta-item">&#35; {_esc(meta["commit"])}</span>')
    if meta.get("date"):
        parts.append(f'<span class="git-meta-item">&#128197; {_esc(meta["date"])}</span>')
    if meta.get("validation"):
        parts.append(f'<span class="git-meta-item">&#10003; {_esc(meta["validation"])}</span>')
    if meta.get("url"):
        parts.append(f'<a class="git-meta-item" href="{_esc(meta["url"])}" target="_blank">&#128279; View commit</a>')
    # joined with a visible separator, not just CSS gap, since gap produces no
    # actual character between items, so copy-pasting the rendered text (e.g.
    # into a ticket or chat) runs everything together with no space at all
    meta_row = f'<div class="git-meta">{" &middot; ".join(parts)}</div>' if parts else ""
    return matched_row + meta_row + _html_code_block(meta)


# Lightweight, per-line, regex-based highlighting for the languages Kingfisher
# actually reports. Not a real parser (doesn't track state across lines, so a
# Python triple-quoted string or a PHP heredoc won't highlight correctly if
# it spans multiple lines), but good enough for the short snippets this
# report shows. Built from scratch rather than embedding a JS library like
# highlight.js or Prism, since that would either need a CDN (breaks the
# self-contained/offline-opening file) or bundling a few hundred KB of
# someone else's code for what's really just a handful of config file types.
_LANG_PATTERNS = {
    "json": re.compile(
        r'(?P<key>"(?:\\.|[^"\\])*")\s*(?=:)'
        r'|(?P<str>"(?:\\.|[^"\\])*")'
        r'|(?P<kw>\btrue\b|\bfalse\b|\bnull\b)'
        r'|(?P<num>-?\b\d+\.?\d*\b)'
    ),
    "php": re.compile(
        r'(?P<com>//[^\n]*|#[^\n]*)'
        r'|(?P<str>\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
        r'|(?P<var>\$[A-Za-z_]\w*)'
        r'|(?P<kw>\b(?:function|class|public|private|protected|static|return|if|else|elseif|'
        r'foreach|while|for|new|echo|require|require_once|include|use|namespace|try|catch|throw)\b)'
        r'|(?P<num>\b\d+\.?\d*\b)'
    ),
    "python": re.compile(
        r'(?P<com>#[^\n]*)'
        r'|(?P<str>\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
        r'|(?P<kw>\b(?:def|class|import|from|return|if|elif|else|for|while|try|except|'
        r'with|as|lambda|yield|None|True|False)\b)'
        r'|(?P<num>\b\d+\.?\d*\b)'
    ),
    "javascript": re.compile(
        r'(?P<com>//[^\n]*)'
        r'|(?P<str>`(?:\\.|[^`\\])*`|\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
        r'|(?P<kw>\b(?:function|const|let|var|return|if|else|for|while|class|new|'
        r'import|export|from|async|await|try|catch)\b)'
        r'|(?P<num>\b\d+\.?\d*\b)'
    ),
    "yaml": re.compile(
        r'(?P<com>#[^\n]*)'
        r'|(?P<key>^\s*[\w.\-]+(?=\s*:))'
        r'|(?P<str>\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
    ),
    "shell": re.compile(
        r'(?P<com>#[^\n]*)'
        r'|(?P<str>\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
        r'|(?P<var>\$\{?\w+\}?)'
        r'|(?P<kw>\b(?:if|then|else|elif|fi|for|do|done|while|export|function|case|esac)\b)'
    ),
}
_LANG_ALIASES = {
    "js": "javascript", "ts": "javascript", "typescript": "javascript",
    "py": "python", "yml": "yaml", "bash": "shell", "sh": "shell",
}
_LANG_FALLBACK = re.compile(
    r'(?P<com>//[^\n]*|#[^\n]*)'
    r'|(?P<str>\'(?:\\.|[^\'\\])*\'|"(?:\\.|[^"\\])*")'
)


def highlight_line(text, language):
    """One line of code as HTML with per-token <span> classes, or just the
    escaped plain text for a language we don't have rules for."""
    key = _LANG_ALIASES.get((language or "").lower(), (language or "").lower())
    pattern = _LANG_PATTERNS.get(key, _LANG_FALLBACK)
    out = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            out.append(_esc(text[pos:m.start()]))
        out.append(f'<span class="tok-{m.lastgroup}">{_esc(m.group())}</span>')
        pos = m.end()
    out.append(_esc(text[pos:]))
    return "".join(out)


def _html_code_block(meta):
    """The fetched source lines around a secret finding, if any, so the
    report shows the actual code rather than just a link to go look it up."""
    code = meta.get("code")
    if not code:
        return ""
    line_no = str(meta.get("line_no", ""))
    language = meta.get("language", "")
    rows = []
    for num in sorted(code, key=int):
        hit = num == line_no
        row_class = "code-line-hit" if hit else "code-line"
        rows.append(f'<div class="{row_class}"><span class="code-line-no">{_esc(num)}</span>'
                    f'<span class="code-line-text">{highlight_line(code[num], language)}</span></div>')
    return f'<div class="code-block">{"".join(rows)}</div>'


def _html_screenshot_block(evidence):
    """A screenshot referenced in a finding's evidence, embedded inline as
    base64 so the HTML report stays one self-contained file. Silently
    produces nothing if the evidence isn't JSON, doesn't name a screenshot,
    or that file is missing (moved, cleaned up, wrong machine), since a
    report-enrichment step failing shouldn't take the whole report down."""
    try:
        meta = json.loads(evidence)
    except (ValueError, TypeError):
        return ""
    if not isinstance(meta, dict) or not meta.get("screenshot"):
        return ""
    path = Path(meta["screenshot"])
    try:
        data = base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return ""
    return (f'<div class="screenshot-block"><img src="data:image/png;base64,{data}" '
            f'alt="Screenshot of {_esc(path.stem)}" loading="lazy"></div>')


def _html_finding_card(check, summary, group, csv_paths, workspace):
    meta = _check_meta(check)
    sev = group[0].severity
    style, sev_label = SEVERITY_STYLE[sev]
    scopes = sorted({g.scope for g in group})
    card_id = f"card-{check}-{abs(hash(summary)) % 100000}"

    search_blob = _esc((meta["title"] + " " + summary + " " + " ".join(scopes)).lower())

    if len(scopes) == 1:
        affected_html = f'<a href="{_esc(link_for_scope(workspace, scopes[0]))}">{_esc(_strip_scope_prefix(scopes[0]))}</a>'
        resource_list_html = ""
    else:
        shown = scopes[:5]
        rest = scopes[5:]
        items = "".join(
            f'<li><a href="{_esc(link_for_scope(workspace, s))}">{_esc(_strip_scope_prefix(s))}</a></li>'
            for s in shown
        )
        items += "".join(
            f'<li class="extra-resource hidden"><a href="{_esc(link_for_scope(workspace, s))}">{_esc(_strip_scope_prefix(s))}</a></li>'
            for s in rest
        )
        more_btn = (
            f'<li><button class="btn-plain" onclick="showMore(\'{card_id}\', this)">+{len(rest)} more</button></li>'
            if rest else ""
        )
        affected_html = f'{len(scopes)} resources'
        resource_list_html = f'<ul class="resource-list" id="{card_id}">{items}{more_btn}</ul>'

    copy_list = ", ".join(_strip_scope_prefix(s) for s in scopes)
    copy_btn = (
        f'<button class="btn-plain" onclick="copyText(\'{_esc(copy_list)}\', this)">Copy list</button>'
        if len(scopes) > 1 else ""
    )

    csv_html = ""
    if check in csv_paths:
        csv_html = f'<p class="csv-note">Full list exported to <code>{_esc(csv_paths[check].name)}</code></p>'

    remediation_html = ""
    if meta["remediation"]:
        remediation_html = (
            f'<div class="field"><span class="label">Remediation</span>{_esc(meta["remediation"])}</div>'
        )

    references_html = ""
    if meta["references"]:
        links = "; ".join(f'<a href="{_esc(url)}" target="_blank">{_esc(title)}</a>' for title, url in meta["references"])
        references_html = f'<div class="field"><span class="label">Reference</span>{links}</div>'

    # collapsed by default, always: a workspace with hundreds of findings
    # becomes unreadable if they're all pre-expanded. The sidebar's expand-all
    # button is there for when someone actually wants that.
    return f"""
    <details class="card" data-search="{search_blob}" style="--card-accent: var(--sev-{sev});">
      <summary>
        <span class="dot" style="background: var(--sev-{sev});"></span>
        <span class="card-title">{_esc(meta["title"])}</span>
        <span class="badge" style="background: var(--sev-{sev});">{_esc(sev_label)}</span>
      </summary>
      <div class="card-body">
        <div class="field">{_esc(summary)}</div>
        {_html_git_meta_row(group[0].evidence) if group else ""}
        {_html_screenshot_block(group[0].evidence) if group else ""}
        <div class="field">
          <span class="label">Affected</span>
          {affected_html} {copy_btn}
          {resource_list_html}
          {csv_html}
        </div>
        {remediation_html}
        {references_html}
      </div>
    </details>"""


def _html_severity_section(sev, groups, csv_paths, workspace):
    style, sev_label = SEVERITY_STYLE[sev]
    plural = "" if len(groups) == 1 else "s"
    cards = "".join(
        _html_finding_card(check, summary, group, csv_paths, workspace)
        for (check, summary), group in groups.items()
    )
    return f"""
  <section class="sev-section" data-sev="{sev}">
    <div class="sev-heading">
      <span class="dot" style="background: var(--sev-{sev});"></span>
      {_esc(sev_label)} <span class="count">({len(groups)} finding{plural})</span>
    </div>
    {cards}
  </section>"""


def render_html_report(result: RunResult, csv_paths=None):
    """Same data as the Markdown report and the terminal, rendered as a
    self-contained, filterable, dark/light HTML page with BitBadger's
    own branding. No external network dependency, opens offline."""
    csv_paths = csv_paths or {}
    by_sev = {s: [f for f in result.findings if f.severity == s] for s in SEVERITY_ORDER}
    group_counts = {s: len(group_findings(by_sev[s])) for s in SEVERITY_ORDER}

    filter_rows = "".join(
        f'<label class="sev-filter-row">'
        f'<input type="checkbox" checked onchange="toggleSeverity(\'{sev}\', this)">'
        f'<span class="dot" style="background: var(--sev-{sev});"></span>'
        f'{_esc(SEVERITY_STYLE[sev][1])}<span class="count">{group_counts[sev]}</span></label>'
        for sev in SEVERITY_ORDER if group_counts[sev]
    )

    sections = "".join(
        _html_severity_section(sev, group_findings(by_sev[sev]), csv_paths, result.workspace)
        for sev in SEVERITY_ORDER if by_sev[sev]
    )

    interrupted_html = ""
    if result.interrupted:
        interrupted_html = (
            '<div class="banner-interrupted">Cancelled before the sweep finished. '
            'Only covers what was collected up to that point.</div>'
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BitBadger report: {_esc(result.workspace)}</title>
{_HTML_STYLE}
</head>
<body>
<div class="layout">
  <aside class="sidebar">
    <div class="brand">
      <span class="logo-dark">{_BADGER_MARK_DARK}</span>
      <span class="wordmark"><span class="bit">Bit</span>Badger</span>
    </div>
    <div class="meta">
      {_esc(result.workspace)} ({_esc(result.role)})<br>
      Generated {_esc(pretty_ts(result.started_at))} &middot; v{VERSION}
    </div>
    {interrupted_html}
    <button class="theme-toggle" onclick="toggleTheme()">Toggle theme</button>
    <div>
      <h4>Search</h4>
      <input type="text" placeholder="Search findings..." oninput="filterCards(this.value)">
    </div>
    <div>
      <h4>Severity</h4>
      {filter_rows}
    </div>
    <div class="btn-row">
      <button class="btn-plain" onclick="expandAll(true)">Expand all</button>
      <button class="btn-plain" onclick="expandAll(false)">Collapse all</button>
    </div>
  </aside>
  <main>
    {sections if sections else '<p>No findings recorded.</p>'}
    <footer>Generated by BitBadger v{VERSION}, a Bitbucket Cloud configuration auditor.</footer>
  </main>
</div>
{_HTML_SCRIPT}
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _write_audit_output(result, out_path, report_path, html_path=None):
    out_dir = Path(report_path).resolve().parent

    csv_paths = {}
    for (check, _summary), group in group_findings(result.findings).items():
        scopes = {g.scope for g in group}
        if len(scopes) > CSV_THRESHOLD and _check_meta(check)["csv_name"]:
            csv_paths[check] = write_affected_csv(check, group, result.workspace, out_dir)

    with open(out_path, "w") as f:
        json.dump({"workspace": result.workspace, "role": result.role,
                   "started_at": result.started_at, "interrupted": result.interrupted,
                   "raw": result.raw, "findings": [asdict(f) for f in result.findings]}, f, indent=2)
    with open(report_path, "w") as f:
        f.write(render_report(result, csv_paths))
    if html_path:
        with open(html_path, "w") as f:
            f.write(render_html_report(result, csv_paths))

    return csv_paths


def cmd_audit(args):
    token = os.environ.get("BB_TOKEN")
    if not token:
        sys.exit("Set BB_TOKEN in the environment first.")
    email = os.environ.get("BB_EMAIL")
    client = BitbucketClient(token, email)

    global LIVE_ANNOUNCE_ENABLED
    LIVE_ANNOUNCE_ENABLED = args.verbose

    print_scan_banner()
    log_line("info-0", f"Starting audit of workspace '{args.workspace}' as role={args.role}")

    result = RunResult(workspace=args.workspace, role=args.role,
                        started_at=datetime.now(timezone.utc).isoformat())

    try:
        check_workspace(client, result, args.workspace)
        projects = check_projects(client, result, args.workspace)
        for proj in projects:
            check_project_deploy_keys(client, result, args.workspace, proj.get("key"))
        check_snippets(client, result, args.workspace)

        repos, resp = client.get_paginated(f"repositories/{args.workspace}")
        record_raw(result, "workspace", "GET /repositories/{ws}", resp.status_code)
        log_line("info-0", f"{len(repos)} repositories visible to this token")

        tty = sys.stderr.isatty()
        for i, repo in enumerate(repos, 1):
            if args.verbose:
                sys.stderr.write(f"({i}/{len(repos)}) {repo['slug']}\n")
            elif tty:
                sys.stderr.write(f"\r{paint('scanning', '2')} ({i}/{len(repos)}) {repo['slug']:<50}")
                sys.stderr.flush()
            elif i == 1 or i % 10 == 0 or i == len(repos):
                log_line("info-0", f"scanning... {i}/{len(repos)}")
            check_repo(client, result, args.workspace, repo)
        if not args.verbose and tty and repos:
            sys.stderr.write("\n")

        check_global_low_risk_battery(client, result)
        check_manual_items(result)
    except KeyboardInterrupt:
        result.interrupted = True
        sys.stderr.write("\n")
        log_line("warn-0", "Cancelled by user, writing partial results collected so far.")

    csv_paths = _write_audit_output(result, args.out, args.report, args.html)

    status = "Cancelled (partial)" if result.interrupted else "Completed"
    outputs = [args.out, args.report] + ([args.html] if args.html else []) + [str(p) for p in csv_paths.values()]
    log_line("info-0", f"{status} audit, wrote {', '.join(outputs)}")
    print_grouped_findings(result, csv_paths)

    if result.interrupted:
        sys.exit(130)


def cmd_compare(args):
    with open(args.admin) as f:
        admin_data = json.load(f)
    with open(args.standard) as f:
        standard_data = json.load(f)

    lines = [
        f"# Least-privilege diff for {admin_data['workspace']}",
        f"_Admin run: {pretty_ts(admin_data['started_at'])} / Standard run: {pretty_ts(standard_data['started_at'])}_",
        "",
        "Endpoints that returned success under the **downgraded standard-user token**. "
        "Verify each is an intended grant, not a leftover admin-scope artefact.",
        "",
    ]

    admin_raw, standard_raw = admin_data["raw"], standard_data["raw"]
    flagged = 0
    for scope, endpoints in standard_raw.items():
        for endpoint, status in endpoints.items():
            admin_status = admin_raw.get(scope, {}).get(endpoint)
            if status == 200 and admin_status == 200:
                lines.append(f"- `{scope}` `{endpoint}` still returns 200 under standard token")
                flagged += 1

    admin_repo_scopes = {s for s in admin_raw if s.startswith("repo:")}
    standard_repo_scopes = {s for s in standard_raw if s.startswith("repo:")}
    still_visible = standard_repo_scopes
    gone = admin_repo_scopes - standard_repo_scopes
    lines.append("")
    lines.append(f"Repos visible under admin token: {len(admin_repo_scopes)}")
    lines.append(f"Repos visible under standard token: {len(still_visible)}")
    lines.append(f"Repos no longer visible after downgrade: {len(gone)}")
    if not flagged:
        lines.append("")
        lines.append("No admin-scoped endpoint remained accessible after downgrade on the endpoints checked.")

    with open(args.report, "w") as f:
        f.write("\n".join(lines))
    print(f"[+] wrote {args.report}", file=sys.stderr)


class _BannerVersionAction(argparse.Action):
    """Like the builtin version action, but shows the stacked banner first."""
    def __init__(self, option_strings, dest, **kwargs):
        kwargs.setdefault("nargs", 0)
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print_help_banner()
        print(f"BitBadger {VERSION}")
        parser.exit()


def main():
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print_help_banner()

    parser = argparse.ArgumentParser(description=__doc__,
                                      formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action=_BannerVersionAction)
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run the config sweep for one credential/role")
    p_audit.add_argument("--workspace", required=True)
    p_audit.add_argument("--role", required=True, choices=["admin", "standard"])
    p_audit.add_argument("--out", required=True, help="raw JSON output path")
    p_audit.add_argument("--report", required=True, help="markdown report output path")
    p_audit.add_argument("--html", help="optional HTML report output path")
    p_audit.add_argument("--verbose", action="store_true",
                         help="show per-repository progress and live critical/high call-outs as they're "
                              "found, instead of just a grouped summary at the end")
    p_audit.set_defaults(func=cmd_audit)

    p_compare = sub.add_parser("compare", help="Diff an admin run against a post-downgrade standard run")
    p_compare.add_argument("--admin", required=True)
    p_compare.add_argument("--standard", required=True)
    p_compare.add_argument("--report", required=True)
    p_compare.set_defaults(func=cmd_compare)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.stderr.write("\nCancelled.\n")
        sys.exit(130)
