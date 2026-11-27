#!/usr/bin/env python3
"""
Generates a fully synthetic example report using bitbadger's own rendering
pipeline, covering every registered check type plus one secret finding per
language the HTML report syntax-highlights (JSON, PHP, Python, JavaScript,
YAML, shell), so the sample output in examples/ actually demonstrates the
full range of what a real run can look like, not just a handful of checks.

Every workspace name, repository, person and secret below is fictional,
invented for this demo, and not derived from any real engagement.

Usage:
    python3 examples/generate_example_report.py
"""
import base64
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bitbadger as bb

WORKSPACE = "acme-corp"
OUT_DIR = Path(__file__).resolve().parent

# a small placeholder image standing in for a real browser screenshot, so the
# evidence-with-screenshot rendering path shows up in the example too
PLACEHOLDER_PNG = OUT_DIR / "demo-screenshot.png"
PLACEHOLDER_PNG.write_bytes(base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAMgAAABkCAYAAADc9wqxAAAACXBIWXMAAAsTAAALEwEAmpwY"
    "AAAAHUlEQVR4nO3BAQ0AAADCoPdPbQ43oAAAAAAAAIC3AQnEAAHOTfqRAAAAAElFTkSuQmCC"
))


def code_evidence(language, code, hit_line, extra=None):
    evidence = {"line_no": hit_line, "language": language, "code": code}
    if extra:
        evidence.update(extra)
    return json.dumps(evidence)


def screenshot_evidence():
    # a bare relative filename, not an absolute path: the HTML report reads
    # this file's bytes and embeds them at generation time, while the
    # Markdown report just links to it, so it needs to resolve portably for
    # anyone who clones this repo, not just point at this machine
    return json.dumps({"screenshot": PLACEHOLDER_PNG.name})


result = bb.RunResult(workspace=WORKSPACE, role="admin",
                       started_at=datetime(2026, 1, 15, 9, 30, tzinfo=timezone.utc).isoformat())

# ===========================================================================
# Secrets: one example per syntax-highlighted language
# ===========================================================================

bb.CHECK_REGISTRY["secret-aws-access-token"] = {
    "severity": "critical", "title": "AWS access key and secret pair", "csv_name": None,
    "description": "An AWS access key ID paired with a secret access key, which together "
                    "can provide full programmatic access to AWS resources.",
    "remediation": "Rotate or revoke the key immediately in IAM, then remove it from git history.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-aws-access-token", "repo:payment-api",
       "AWS access key found in config/legacy_settings.py:42 (commit a1b2c3d4e5f6).",
       code_evidence("python", {
           "41": "# legacy settings, do not use in new code",
           "42": "AWS_SECRET_ACCESS_KEY = 'FAKEsecretFAKEsecretFAKEsecretFAKEsecret'",
           "43": "AWS_ACCESS_KEY_ID = 'AKIAFAKEEXAMPLE00000'",
       }, 42, {
           "matched": "AKIAFAKEEXAMPLE00000",
           "author": "Alex Example <alex@example-corp.test>", "commit": "a1b2c3d4e5f6",
           "date": "2024-03-11", "validation": "Active Credential",
           "url": "https://bitbucket.org/acme-corp/payment-api/commits/a1b2c3d4e5f6#Lconfig/legacy_settings.pyF42",
       }))

bb.CHECK_REGISTRY["secret-gcp-service-account"] = {
    "severity": "critical", "title": "Google (GCP) Service-account", "csv_name": None,
    "description": "A full GCP service account key, including the private key material "
                    "needed to authenticate as that service account.",
    "remediation": "Treat as compromised. Revoke the key in GCP IAM, then remove it from git history.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-gcp-service-account", "repo:data-pipeline",
       "Google (GCP) Service-account found in creds/service-account.json:1 (commit b2c3d4e5f6a7).",
       code_evidence("json", {
           "1": "{",
           "2": '  "type": "service_account",',
           "3": '  "project_id": "acme-demo-project",',
           "4": '  "private_key_id": "0000000000000000000000000000000000fake",',
           "5": '  "private_key": "-----BEGIN PRIVATE KEY-----\\nFAKEKEYDATA\\n-----END PRIVATE KEY-----\\n",',
           "6": '  "client_email": "demo@acme-demo-project.iam.gserviceaccount.com"',
           "7": "}",
       }, 1, {
           "matched": "service_account",
           "author": "Jordan Example <jordan@example-corp.test>", "commit": "b2c3d4e5f6a7",
           "date": "2023-09-02", "validation": "Active Credential",
           "url": "https://bitbucket.org/acme-corp/data-pipeline/commits/b2c3d4e5f6a7#Lcreds/service-account.jsonF1",
       }))

bb.CHECK_REGISTRY["secret-generic-credential-uri"] = {
    "severity": "high", "title": "Password embedded in a connection URI", "csv_name": None,
    "description": "A password embedded directly in a service connection URI, exposing "
                    "direct access to the referenced service to anyone who can read the code.",
    "remediation": "Move the credential to a secrets manager or environment variable, rotate it.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-generic-credential-uri", "repo:legacy-api",
       "Password embedded in a connection URI found in config/database.php:5 (commit c3d4e5f6a7b8).",
       code_evidence("php", {
           "1": "<?php",
           "2": "// database credentials",
           "3": "$db_host = 'db.internal.example-corp.test';",
           "4": "$db_user = 'app_user';",
           "5": "$db_pass = 'Fake-Passw0rd-123!';",
           "6": "$conn = new mysqli($db_host, $db_user, $db_pass);",
       }, 5, {
           "matched": "Fake-Passw0rd-123!",
           "author": "Sam Example <sam@example-corp.test>", "commit": "c3d4e5f6a7b8",
           "date": "2022-11-20", "validation": "Assumed Valid (Not Live-Validated)",
           "url": "https://bitbucket.org/acme-corp/legacy-api/commits/c3d4e5f6a7b8#Lconfig/database.phpF5",
       }))

bb.CHECK_REGISTRY["secret-private-key"] = {
    "severity": "high", "title": "Identified a Private Key", "csv_name": None,
    "description": "A private key, which may compromise cryptographic security and "
                    "sensitive data encryption.",
    "remediation": "Treat as compromised. Rotate the key and remove it from git history.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-private-key", "repo:infra-configs",
       "Identified a Private Key in deploy/secrets.yaml:4 (commit d4e5f6a7b8c9).",
       code_evidence("yaml", {
           "1": "apiVersion: v1",
           "2": "kind: Secret",
           "3": "metadata:",
           "4": "  name: deploy-key",
           "5": "data:",
           "6": "  id_rsa: |",
           "7": "    -----BEGIN OPENSSH PRIVATE KEY-----",
           "8": "    FAKEKEYDATAFAKEKEYDATAFAKEKEYDATA",
           "9": "    -----END OPENSSH PRIVATE KEY-----",
       }, 4, {
           "matched": "BEGIN OPENSSH PRIVATE KEY",
           "author": "Priya Example <priya@example-corp.test>", "commit": "d4e5f6a7b8c9",
           "date": "2021-06-14", "validation": "Assumed Valid (Not Live-Validated)",
           "url": "https://bitbucket.org/acme-corp/infra-configs/commits/d4e5f6a7b8c9#Ldeploy/secrets.yamlF4",
       }))

bb.CHECK_REGISTRY["secret-vault-service-token"] = {
    "severity": "high", "title": "Identified a Vault Service Token", "csv_name": None,
    "description": "A HashiCorp Vault service token, potentially compromising infrastructure "
                    "security and access to sensitive data stored in Vault.",
    "remediation": "Revoke the token in Vault, then remove it from git history.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-vault-service-token", "repo:internal-tools",
       "Identified a Vault Service Token in src/config.js:8 (commit e5f6a7b8c9d0).",
       code_evidence("javascript", {
           "7": "// Vault access for the build pipeline",
           "8": "const VAULT_TOKEN = 'hvs.FAKEexampleFAKEexampleFAKE';",
           "9": "module.exports = { VAULT_TOKEN };",
       }, 8, {
           "matched": "hvs.FAKEexampleFAKEexampleFAKE",
           "author": "Morgan Example <morgan@example-corp.test>", "commit": "e5f6a7b8c9d0",
           "date": "2024-07-30", "validation": "Assumed Valid (Not Live-Validated)",
           "url": "https://bitbucket.org/acme-corp/internal-tools/commits/e5f6a7b8c9d0#Lsrc/config.jsF8",
       }))

bb.CHECK_REGISTRY["secret-generic-api-key"] = {
    "severity": "medium", "title": "Generic API key found in a shell script", "csv_name": None,
    "description": "An API key exported as an environment variable in a shell script "
                    "checked into the repository.",
    "remediation": "Move to a secrets manager or CI/CD variable store, rotate the key.",
    "references": [("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")],
}
bb.add(result, "secret-generic-api-key", "repo:docs-site",
       "Generic API key found in scripts/deploy.sh:3 (commit f6a7b8c9d0e1).",
       code_evidence("shell", {
           "1": "#!/bin/bash",
           "2": "set -euo pipefail",
           "3": "export DEPLOY_API_KEY=\"fake_1234567890abcdefFAKE\"",
           "4": "curl -H \"Authorization: Bearer $DEPLOY_API_KEY\" https://deploy.example-corp.test/trigger",
       }, 3, {
           "matched": "fake_1234567890abcdefFAKE",
           "author": "Taylor Example <taylor@example-corp.test>", "commit": "f6a7b8c9d0e1",
           "date": "2025-02-18", "validation": "Assumed Valid (Not Live-Validated)",
           "url": "https://bitbucket.org/acme-corp/docs-site/commits/f6a7b8c9d0e1#Lscripts/deploy.shF3",
       }))

# ===========================================================================
# Workspace-level
# ===========================================================================

bb.add(result, "workspace-visibility", "workspace", "Workspace is not marked private.", WORKSPACE)
bb.add(result, "workspace-permissions", "workspace",
       "14 workspace members; 3 with Owner permission.",
       json.dumps(["priya.example", "sam.example", "jordan.example"]))
bb.add(result, "snippet-public", "snippet:a1b2c3",
       "Snippet 'db-migration-notes' is public, readable by anyone on the internet, "
       "including anonymous users, and (if workspace-owned) editable by any workspace member.")

# ===========================================================================
# Project-level
# ===========================================================================

bb.add(result, "project-visibility", "project:DEMO", "Project is not marked private.")
bb.add(result, "project-deploy-keys-present", "project:DEMO",
       "Project-level access key(s) present. Confirm still in use and least-privilege (read-only).",
       '1 key(s): ["ci-pipeline-bot"]')
bb.add(result, "project-deploy-keys-unreadable", "project:LEGACY",
       "Token lacked permission to read project-level access keys.")
bb.add(result, "project-access-tokens-confirmed-empty", "project:DEMO",
       "No access tokens configured.", screenshot_evidence())
bb.add(result, "project-access-tokens-needs-review", "project:LEGACY",
       "Access tokens page for LEGACY did not match the confirmed-empty state.", screenshot_evidence())

# ===========================================================================
# Repository-level
# ===========================================================================

bb.add(result, "repo-visibility", "repo:customer-portal", "Repository is not marked private.")

for slug in ("payment-api", "customer-portal", "internal-tools", "marketing-site", "docs-site"):
    bb.add(result, "branch-push-unrestricted", f"repo:{slug}",
           "No push restriction on the default branch. Anyone with write access can "
           "push directly, bypassing code review entirely.", "main")
    bb.add(result, "branch-force-push-allowed", f"repo:{slug}",
           "Force-push is not restricted on the default branch. History on this branch, "
           "including the audit trail of past commits, can be rewritten.", "main")
    bb.add(result, "branch-no-required-approvals", f"repo:{slug}",
           "No required-approvals merge check on the default branch. A pull request can "
           "merge with zero independent review.", "main")

bb.add(result, "branch-delete-allowed", "repo:payment-api",
       "Branch deletion is not restricted on the default branch.", "main")
bb.add(result, "branch-restrictions", "repo:legacy-api",
       "Token lacked permission to read branch restrictions.")

for slug in ("payment-api", "customer-portal", "internal-tools", "marketing-site", "docs-site", "mobile-app"):
    bb.add(result, "no-default-reviewers", f"repo:{slug}", "No default reviewers configured.")
bb.add(result, "default-reviewers-configured", "repo:infra-configs",
       "Default reviewers are configured for infra-configs.", screenshot_evidence())
bb.add(result, "default-reviewers-unreadable", "repo:legacy-api",
       "Token lacked permission to read default reviewers.")

bb.add(result, "webhook-insecure-scheme", "repo:marketing-site",
       "Webhook target uses plain HTTP, not HTTPS.", "http://build-notify.example-corp.test/hook")
bb.add(result, "webhook-internal-target", "repo:internal-tools",
       "Webhook targets what looks like an internal/private address. Possible SSRF "
       "pivot if this URL is ever user-influenced.", "http://10.0.4.12/notify")
bb.add(result, "webhook-metadata-target", "repo:internal-tools",
       "Webhook targets the cloud metadata address.", "http://169.254.169.254/latest/meta-data/")
bb.add(result, "webhooks-unreadable", "repo:legacy-api",
       "Token lacked permission to read webhooks.")

bb.add(result, "deploy-keys-present", "repo:internal-tools",
       "Deploy key(s) present. Confirm still in use and least-privilege (read-only).",
       '2 key(s): ["ci-build-bot", "legacy-deploy-2019"]')
bb.add(result, "deploy-keys-unreadable", "repo:legacy-api",
       "Token lacked permission to read deploy keys.")

bb.add(result, "access-tokens-confirmed-empty", "repo:payment-api",
       "No access tokens configured.", screenshot_evidence())
bb.add(result, "access-tokens-needs-review", "repo:legacy-api",
       "Access tokens page for legacy-api did not match the confirmed-empty state.", screenshot_evidence())

bb.add(result, "pipelines-var-not-secured", "repo:customer-portal",
       "Pipeline variable 'DEPLOY_TOKEN' looks sensitive but is not marked 'secured', "
       "so its value prints in plaintext in build logs. This is a name-pattern match "
       "only, confirm manually that it actually holds a secret.")
bb.add(result, "pipelines-unreadable", "repo:legacy-api",
       "Token lacked permission to read pipelines configuration.")

# ===========================================================================
# Workspace SSH keys (browser sweep)
# ===========================================================================

bb.add(result, "workspace-ssh-keys-confirmed-empty", "workspace",
       "No SSH keys configured.", screenshot_evidence())

# (needs-review variant shown as a second, separate demo workspace-scoped finding
# would collide on scope with the line above, so it's omitted here deliberately,
# a real run only ever has one workspace)

# ===========================================================================
# Standard-user access-boundary check
# ===========================================================================

bb.add(result, "admin-page-blocked", "workspace",
       "workspace-access-tokens: correctly blocked for this account.", screenshot_evidence())
bb.add(result, "admin-page-accessible", "repo:legacy-api",
       "repo-access-tokens-legacy-api: did not show a clear access-denied signal, "
       "review needed.", screenshot_evidence())

# ===========================================================================
# Infrastructure (Atlassian's own)
# ===========================================================================

bb.add(result, "missing-security-headers", "global:bitbucket.org",
       "Missing headers: content-security-policy (Atlassian-managed infra, informational only).")
bb.add(result, "permissive-cors", "global:api.bitbucket.org",
       "Access-Control-Allow-Origin is set to * (Atlassian-managed infra, informational only).")
bb.add(result, "server-header-disclosure", "global:bitbucket.org", "Server header: AtlassianEdge")

# ===========================================================================
# Manual / UI-only items
# ===========================================================================

bb.add(result, "manual-ip-allowlist", "global",
       "Check under bitbucket.org/<workspace>/workspace/settings/access-controls (Premium).")
bb.add(result, "manual-oauth-consumers", "global",
       "Check under Workspace settings > Apps and features > OAuth consumers.")
bb.add(result, "manual-marketplace-apps", "global",
       "Check under workspace/settings/installed-apps.")
bb.add(result, "manual-access-tokens", "global",
       "Check under Repository/Project/Workspace settings > Access tokens.")
bb.add(result, "manual-app-passwords", "global",
       "Check under bitbucket.org/account/settings/app-passwords (per-user page, "
       "requires that user's own login).")
bb.add(result, "manual-audit-log", "global",
       "Check under workspace/settings > Security > Audit log (180-day retention "
       "without Atlassian Guard).")

# ===========================================================================
# Out of scope
# ===========================================================================

bb.add(result, "org-sso-2fa", "global",
       "Check under admin.atlassian.com > Security > Authentication policies. No "
       "Bitbucket workspace-level equivalent.")
bb.add(result, "org-saml-idp", "global",
       "Check under admin.atlassian.com > Security > Identity providers.")

bb.add(result, "workspace-fetch", "workspace",
       "Could not fetch workspace (HTTP 403), check token scope.")

# relative screenshot filenames in evidence only resolve correctly if the
# working directory is examples/ itself, same place the reports land
os.chdir(OUT_DIR)
bb._write_audit_output(result, "example-run.json", "example-report.md", "example-report.html")
print(f"[+] wrote example-run.json, example-report.md, example-report.html to {OUT_DIR}")
