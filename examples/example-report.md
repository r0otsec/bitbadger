# BitBadger: Bitbucket Cloud configuration audit for acme-corp (admin)
_Generated 15-01-2026 09:30 · BitBadger v0.2.0_

## Summary

**TOTAL: 48 distinct findings**  🟣 CRITICAL: 3  🔴 HIGH: 9  🟠 MEDIUM: 6  🟡 LOW: 3  ⚪ INFO: 10  🔵 MANUAL: 15  ⚫ OUT OF SCOPE: 2

_Counts are distinct finding types, not raw per-repo instances. See each entry's "Affected" line for how many resources it actually hits._

<details open>
<summary>🟣 CRITICAL (3 findings)</summary>

### AWS access key and secret pair

**Detail:** AWS access key found in config/legacy_settings.py:42 (commit a1b2c3d4e5f6).

**Affected:** payment-api ([link](https://bitbucket.org/acme-corp/payment-api))

**Evidence:** matched: AKIAFAKEEXAMPLE00000, author: Alex Example <alex@example-corp.test>, commit: a1b2c3d4e5f6, date: 2024-03-11, validation: Active Credential, url: https://bitbucket.org/acme-corp/payment-api/commits/a1b2c3d4e5f6#Lconfig/legacy_settings.pyF42

```python
  41: # legacy settings, do not use in new code
> 42: AWS_SECRET_ACCESS_KEY = 'FAKEsecretFAKEsecretFAKEsecretFAKEsecret'
  43: AWS_ACCESS_KEY_ID = 'AKIAFAKEEXAMPLE00000'
```

**Remediation:** Rotate or revoke the key immediately in IAM, then remove it from git history.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Google (GCP) Service-account

**Detail:** Google (GCP) Service-account found in creds/service-account.json:1 (commit b2c3d4e5f6a7).

**Affected:** data-pipeline ([link](https://bitbucket.org/acme-corp/data-pipeline))

**Evidence:** matched: service_account, author: Jordan Example <jordan@example-corp.test>, commit: b2c3d4e5f6a7, date: 2023-09-02, validation: Active Credential, url: https://bitbucket.org/acme-corp/data-pipeline/commits/b2c3d4e5f6a7#Lcreds/service-account.jsonF1

```json
> 1: {
  2:   "type": "service_account",
  3:   "project_id": "acme-demo-project",
  4:   "private_key_id": "0000000000000000000000000000000000fake",
  5:   "private_key": "-----BEGIN PRIVATE KEY-----\nFAKEKEYDATA\n-----END PRIVATE KEY-----\n",
  6:   "client_email": "demo@acme-demo-project.iam.gserviceaccount.com"
  7: }
```

**Remediation:** Treat as compromised. Revoke the key in GCP IAM, then remove it from git history.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Webhook targets the cloud metadata address

**Detail:** Webhook targets the cloud metadata address.

**Affected:** internal-tools ([link](https://bitbucket.org/acme-corp/internal-tools))

**Evidence:** http://169.254.169.254/latest/meta-data/

**Remediation:** Remove this webhook destination immediately and treat any credentials reachable via that cloud instance's metadata service as potentially compromised. If a legitimate automation relies on this, re-route it so Bitbucket never has a reason to call that address.

**References:** [OWASP Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html); [AWS: Configure the Instance Metadata Service options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)

</details>

<details open>
<summary>🔴 HIGH (9 findings)</summary>

### Password embedded in a connection URI

**Detail:** Password embedded in a connection URI found in config/database.php:5 (commit c3d4e5f6a7b8).

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Evidence:** matched: Fake-Passw0rd-123!, author: Sam Example <sam@example-corp.test>, commit: c3d4e5f6a7b8, date: 2022-11-20, validation: Assumed Valid (Not Live-Validated), url: https://bitbucket.org/acme-corp/legacy-api/commits/c3d4e5f6a7b8#Lconfig/database.phpF5

```php
  1: <?php
  2: // database credentials
  3: $db_host = 'db.internal.example-corp.test';
  4: $db_user = 'app_user';
> 5: $db_pass = 'Fake-Passw0rd-123!';
  6: $conn = new mysqli($db_host, $db_user, $db_pass);
```

**Remediation:** Move the credential to a secrets manager or environment variable, rotate it.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Identified a Private Key

**Detail:** Identified a Private Key in deploy/secrets.yaml:4 (commit d4e5f6a7b8c9).

**Affected:** infra-configs ([link](https://bitbucket.org/acme-corp/infra-configs))

**Evidence:** matched: BEGIN OPENSSH PRIVATE KEY, author: Priya Example <priya@example-corp.test>, commit: d4e5f6a7b8c9, date: 2021-06-14, validation: Assumed Valid (Not Live-Validated), url: https://bitbucket.org/acme-corp/infra-configs/commits/d4e5f6a7b8c9#Ldeploy/secrets.yamlF4

```yaml
  1: apiVersion: v1
  2: kind: Secret
  3: metadata:
> 4:   name: deploy-key
  5: data:
  6:   id_rsa: |
  7:     -----BEGIN OPENSSH PRIVATE KEY-----
  8:     FAKEKEYDATAFAKEKEYDATAFAKEKEYDATA
  9:     -----END OPENSSH PRIVATE KEY-----
```

**Remediation:** Treat as compromised. Rotate the key and remove it from git history.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Identified a Vault Service Token

**Detail:** Identified a Vault Service Token in src/config.js:8 (commit e5f6a7b8c9d0).

**Affected:** internal-tools ([link](https://bitbucket.org/acme-corp/internal-tools))

**Evidence:** matched: hvs.FAKEexampleFAKEexampleFAKE, author: Morgan Example <morgan@example-corp.test>, commit: e5f6a7b8c9d0, date: 2024-07-30, validation: Assumed Valid (Not Live-Validated), url: https://bitbucket.org/acme-corp/internal-tools/commits/e5f6a7b8c9d0#Lsrc/config.jsF8

```javascript
  7: // Vault access for the build pipeline
> 8: const VAULT_TOKEN = 'hvs.FAKEexampleFAKEexampleFAKE';
  9: module.exports = { VAULT_TOKEN };
```

**Remediation:** Revoke the token in Vault, then remove it from git history.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Workspace is not private

**Detail:** Workspace is not marked private.

**Affected:** workspace ([link](https://bitbucket.org/acme-corp/))

**Evidence:** acme-corp

**Remediation:** Set the workspace to private under Workspace settings > General, then audit every project/repository inside it for any that were relying on that public default.

**References:** [Bitbucket Cloud: Create your workspace](https://support.atlassian.com/bitbucket-cloud/docs/create-your-workspace/)

### Project is not private

**Detail:** Project is not marked private.

**Affected:** DEMO ([link](https://bitbucket.org/acme-corp/workspace/projects/DEMO))

**Remediation:** Set the project to private under Project settings > Details, and audit any repository-level visibility overrides inside it.

**References:** [Bitbucket Cloud: Create a project](https://support.atlassian.com/bitbucket-cloud/docs/create-a-project/)

### Repository is not private

**Detail:** Repository is not marked private.

**Affected:** customer-portal ([link](https://bitbucket.org/acme-corp/customer-portal))

**Remediation:** Set the repository to private under Repository settings > Repository details. Treat anything already pushed while it was public as potentially exposed and rotate any secrets that may have been committed.

**References:** [Bitbucket Cloud: Set repository privacy and forking options](https://support.atlassian.com/bitbucket-cloud/docs/set-repository-privacy-and-forking-options/)

### Webhook targets an internal/private address

**Detail:** Webhook targets what looks like an internal/private address. Possible SSRF pivot if this URL is ever user-influenced.

**Affected:** internal-tools ([link](https://bitbucket.org/acme-corp/internal-tools))

**Evidence:** http://10.0.4.12/notify

**Remediation:** Confirm the destination is intentional. Remove it if it isn't meant to be reachable from Bitbucket's infrastructure; if it must point internally, restrict what that internal endpoint accepts and from where.

**References:** [OWASP Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html); [OWASP Top 10:2021 A10 - Server-Side Request Forgery](https://owasp.org/Top10/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/)

### Unsecured sensitive pipeline variable

**Detail:** Pipeline variable 'DEPLOY_TOKEN' looks sensitive but is not marked 'secured', so its value prints in plaintext in build logs. This is a name-pattern match only, confirm manually that it actually holds a secret.

**Affected:** customer-portal ([link](https://bitbucket.org/acme-corp/customer-portal))

**Remediation:** Edit the variable under Repository settings > Repository variables and enable 'Secured'. Also check whether it's scoped at workspace level when it's only used by one repository, and narrow it if so.

**References:** [Atlassian: Recommended practices for managing secret data in Bitbucket Pipelines](https://support.atlassian.com/bitbucket-cloud/kb/recommended-practices-for-managing-secret-data-in-bitbucket-pipelines/)

### Admin-only page did not show a clear access-denied signal

**Detail:** repo-access-tokens-legacy-api: did not show a clear access-denied signal, review needed.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** If the account genuinely has access to this page, correct its permission level; if the screenshot shows a denial that this check simply didn't recognise, no action is needed.

</details>

<details>
<summary>🟠 MEDIUM (6 findings)</summary>

### Generic API key found in a shell script

**Detail:** Generic API key found in scripts/deploy.sh:3 (commit f6a7b8c9d0e1).

**Affected:** docs-site ([link](https://bitbucket.org/acme-corp/docs-site))

**Evidence:** matched: fake_1234567890abcdefFAKE, author: Taylor Example <taylor@example-corp.test>, commit: f6a7b8c9d0e1, date: 2025-02-18, validation: Assumed Valid (Not Live-Validated), url: https://bitbucket.org/acme-corp/docs-site/commits/f6a7b8c9d0e1#Lscripts/deploy.shF3

```bash
  1: #!/bin/bash
  2: set -euo pipefail
> 3: export DEPLOY_API_KEY="fake_1234567890abcdefFAKE"
  4: curl -H "Authorization: Bearer $DEPLOY_API_KEY" https://deploy.example-corp.test/trigger
```

**Remediation:** Move to a secrets manager or CI/CD variable store, rotate the key.

**References:** [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

### Public snippet exposed

**Detail:** Snippet 'db-migration-notes' is public, readable by anyone on the internet, including anonymous users, and (if workspace-owned) editable by any workspace member.

**Affected:** a1b2c3 ([link](https://bitbucket.org/acme-corp/snippets/a1b2c3))

**Remediation:** Set the snippet's visibility to private, and rotate any credential or secret that was ever pasted into it while it was public.

**References:** [Bitbucket Cloud: Snippets overview](https://support.atlassian.com/bitbucket-cloud/docs/snippets-overview/)

### No push restriction on the default branch

**Detail:** No push restriction on the default branch. Anyone with write access can push directly, bypassing code review entirely.

**Affected:** 5 resources: repo:payment-api, repo:customer-portal, repo:internal-tools, repo:marketing-site, repo:docs-site

**Evidence:** main

**Remediation:** Add a branch restriction on the default branch (and any release branches) limiting push access to a designated maintainers group, under Repository settings > Branch restrictions.

**References:** [Bitbucket Cloud: Configure a project's branch restrictions](https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/); [OpenSSF SCM Best Practices: Default branch should be protected](https://best.openssf.org/SCM-BestPractices/github/repository/missing_default_branch_protection.html)

### Force-push allowed on the default branch

**Detail:** Force-push is not restricted on the default branch. History on this branch, including the audit trail of past commits, can be rewritten.

**Affected:** 5 resources: repo:payment-api, repo:customer-portal, repo:internal-tools, repo:marketing-site, repo:docs-site

**Evidence:** main

**Remediation:** Add a branch restriction blocking force-push on the default branch, limited to a small break-glass group if an exception is ever genuinely needed.

**References:** [Bitbucket Cloud: Configure a project's branch restrictions](https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/)

### No required pull request approvals

**Detail:** No required-approvals merge check on the default branch. A pull request can merge with zero independent review.

**Affected:** 5 resources: repo:payment-api, repo:customer-portal, repo:internal-tools, repo:marketing-site, repo:docs-site

**Evidence:** main

**Remediation:** Set a minimum number of required approvals (at least 1, more for sensitive repositories) under Repository settings > Branch restrictions > Merge checks.

**References:** [Bitbucket Cloud: Suggest or require checks before a merge](https://support.atlassian.com/bitbucket-cloud/docs/suggest-or-require-checks-before-a-merge/)

### Webhook uses plain HTTP

**Detail:** Webhook target uses plain HTTP, not HTTPS.

**Affected:** marketing-site ([link](https://bitbucket.org/acme-corp/marketing-site))

**Evidence:** http://build-notify.example-corp.test/hook

**Remediation:** Update the webhook URL to use HTTPS, and confirm the receiving endpoint actually enforces TLS rather than merely accepting it.

**References:** [Bitbucket Cloud: Manage webhooks](https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/)

</details>

<details>
<summary>🟡 LOW (3 findings)</summary>

### Default branch deletion allowed

**Detail:** Branch deletion is not restricted on the default branch.

**Affected:** payment-api ([link](https://bitbucket.org/acme-corp/payment-api))

**Evidence:** main

**Remediation:** Add a branch restriction blocking deletion of the default branch.

**References:** [Bitbucket Cloud: Configure a project's branch restrictions](https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/)

### No default reviewers configured

**Detail:** No default reviewers configured.

**Affected:** 6 resources: repo:payment-api, repo:customer-portal, repo:internal-tools, repo:marketing-site, repo:docs-site, repo:mobile-app

**Full list:** `repositories-without-default-reviewers.csv`

**Remediation:** Add appropriate default reviewers under Repository settings > Default reviewers.

**References:** [Bitbucket Cloud: Add default reviewers to a project](https://support.atlassian.com/bitbucket-cloud/docs/add-default-reviewers-to-a-project/)

### Wildcarded CORS policy

**Detail:** Access-Control-Allow-Origin is set to * (Atlassian-managed infra, informational only).

**Affected:** api.bitbucket.org ([link](https://api.bitbucket.org/))

**Remediation:** Atlassian-managed infrastructure, no workspace-level remediation applies.

</details>

<details>
<summary>⚪ INFO (10 findings)</summary>

### Workspace owner count

**Detail:** 14 workspace members; 3 with Owner permission.

**Affected:** workspace ([link](https://bitbucket.org/acme-corp/))

**Evidence:** ["priya.example", "sam.example", "jordan.example"]

**Remediation:** Review the Owner list and remove the role from any account that doesn't need full workspace-wide administrative control.

**References:** [Bitbucket Cloud: Create your workspace](https://support.atlassian.com/bitbucket-cloud/docs/create-your-workspace/)

### Project-level access key(s) present

**Detail:** Project-level access key(s) present. Confirm still in use and least-privilege (read-only).

**Affected:** DEMO ([link](https://bitbucket.org/acme-corp/workspace/projects/DEMO))

**Evidence:** 1 key(s): ["ci-pipeline-bot"]

**Remediation:** Confirm every listed access key is still in active use and read-only where write access isn't genuinely required; remove any that aren't.

**References:** [Bitbucket Cloud: Difference between repository, project and workspace access keys](https://support.atlassian.com/bitbucket-cloud/kb/difference-between-repository-project-and-workspace-access-keys/)

### No project access tokens configured

**Detail:** No access tokens configured.

**Affected:** DEMO ([link](https://bitbucket.org/acme-corp/workspace/projects/DEMO))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** None needed. Revisit if project access tokens are introduced later.

**References:** [Bitbucket Cloud: Using access tokens for a project](https://support.atlassian.com/bitbucket-cloud/docs/using-project-access-tokens/)

### Default reviewers configured

**Detail:** Default reviewers are configured for infra-configs.

**Affected:** infra-configs ([link](https://bitbucket.org/acme-corp/infra-configs))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** None needed.

### Deploy key(s) present

**Detail:** Deploy key(s) present. Confirm still in use and least-privilege (read-only).

**Affected:** internal-tools ([link](https://bitbucket.org/acme-corp/internal-tools))

**Evidence:** 2 key(s): ["ci-build-bot", "legacy-deploy-2019"]

**Remediation:** Confirm every listed deploy key is still in active use and read-only where write access isn't genuinely required; remove any that aren't.

**References:** [Bitbucket Cloud: Difference between repository, project and workspace access keys](https://support.atlassian.com/bitbucket-cloud/kb/difference-between-repository-project-and-workspace-access-keys/)

### No repository access tokens configured

**Detail:** No access tokens configured.

**Affected:** payment-api ([link](https://bitbucket.org/acme-corp/payment-api))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** None needed. Revisit if access tokens are introduced later.

**References:** [Bitbucket Cloud: Using access tokens for a repository](https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/)

### No workspace SSH keys configured

**Detail:** No SSH keys configured.

**Affected:** workspace ([link](https://bitbucket.org/acme-corp/))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** None needed. Revisit if an SSH key is added later.

**References:** [Bitbucket Cloud: Set up personal SSH keys](https://support.atlassian.com/bitbucket-cloud/docs/set-up-personal-ssh-keys-on-windows/)

### Admin-only page correctly blocked

**Detail:** workspace-access-tokens: correctly blocked for this account.

**Affected:** workspace ([link](https://bitbucket.org/acme-corp/))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** None needed.

### Missing HTTP security header

**Detail:** Missing headers: content-security-policy (Atlassian-managed infra, informational only).

**Affected:** bitbucket.org ([link](https://bitbucket.org/))

**Remediation:** This is on Atlassian-managed infrastructure (bitbucket.org / api.bitbucket.org), not something the client's workspace configuration controls. Included for completeness, no client-side remediation applies.

### Server header discloses infrastructure

**Detail:** Server header: AtlassianEdge

**Affected:** bitbucket.org ([link](https://bitbucket.org/))

**Remediation:** Informational only, and on Atlassian-managed infrastructure. No action needed.

</details>

<details>
<summary>🔵 MANUAL (15 findings)</summary>

### Project-level access keys unreadable (token lacked permission)

**Detail:** Token lacked permission to read project-level access keys.

**Affected:** LEGACY ([link](https://bitbucket.org/acme-corp/workspace/projects/LEGACY))

**Remediation:** Re-check with a token/account that has project admin permission, or verify manually via the Bitbucket UI.

### Project access tokens page did not match the confirmed-empty state

**Detail:** Access tokens page for LEGACY did not match the confirmed-empty state.

**Affected:** LEGACY ([link](https://bitbucket.org/acme-corp/workspace/projects/LEGACY))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** Review every listed token's scope and expiry; revoke anything stale, overbroad, or no longer in use.

**References:** [Bitbucket Cloud: Using access tokens for a project](https://support.atlassian.com/bitbucket-cloud/docs/using-project-access-tokens/)

### Branch restrictions unreadable (token lacked permission)

**Detail:** Token lacked permission to read branch restrictions.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Remediation:** Re-check with a token/account that has repository admin permission, or verify manually via the Bitbucket UI.

### Default reviewers unreadable (token lacked permission)

**Detail:** Token lacked permission to read default reviewers.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Remediation:** Re-check with a token/account that has repository admin permission, or verify manually via the Bitbucket UI.

### Webhooks unreadable (token lacked permission)

**Detail:** Token lacked permission to read webhooks.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Remediation:** Re-check with a token/account that has repository admin permission, or verify manually via the Bitbucket UI.

### Deploy keys unreadable (token lacked permission)

**Detail:** Token lacked permission to read deploy keys.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Remediation:** Re-check with a token/account that has repository admin permission, or verify manually via the Bitbucket UI.

### Repository access tokens page did not match the confirmed-empty state

**Detail:** Access tokens page for legacy-api did not match the confirmed-empty state.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Evidence:** screenshot: demo-screenshot.png

![screenshot](demo-screenshot.png)

**Remediation:** Review every listed token's scope and expiry; revoke anything stale, overbroad, or no longer in use.

**References:** [Bitbucket Cloud: Using access tokens for a repository](https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/)

### Pipelines config unreadable (token lacked permission)

**Detail:** Token lacked permission to read pipelines configuration.

**Affected:** legacy-api ([link](https://bitbucket.org/acme-corp/legacy-api))

**Remediation:** Re-check with a token/account that has repository admin permission, or verify manually via the Bitbucket UI.

### IP allowlisting not reviewed

**Detail:** Check under bitbucket.org/<workspace>/workspace/settings/access-controls (Premium).

**Affected:** global ([link](https:///))

**Remediation:** Review whether 'Restrict access to certain IP addresses' is enabled and correctly scoped under Workspace settings > Security > Access controls.

**References:** [Bitbucket Cloud: Control access to your private content](https://support.atlassian.com/bitbucket-cloud/docs/control-access-to-your-private-content/)

### OAuth consumers not reviewed

**Detail:** Check under Workspace settings > Apps and features > OAuth consumers.

**Affected:** global ([link](https:///))

**Remediation:** Review each OAuth consumer's granted scopes and callback URL under Workspace settings > Apps and features > OAuth consumers, removing any unused ones.

**References:** [Atlassian developer docs: OAuth consumers](https://developer.atlassian.com/cloud/bitbucket/modules/oauth-consumer/)

### Marketplace app installs not reviewed

**Detail:** Check under workspace/settings/installed-apps.

**Affected:** global ([link](https:///))

**Remediation:** Review installed apps and restrict who can install new ones to workspace admins, under Workspace settings > Apps and features.

**References:** [Bitbucket Cloud apps overview](https://support.atlassian.com/bitbucket-cloud/docs/bitbucket-cloud-apps-overview/)

### Access token inventory not reviewed

**Detail:** Check under Repository/Project/Workspace settings > Access tokens.

**Affected:** global ([link](https:///))

**Remediation:** Review every access token's scope and expiry under its Repository/Project/Workspace settings page, removing anything unused or over-scoped.

**References:** [Bitbucket Cloud: Workspace access token permissions](https://support.atlassian.com/bitbucket-cloud/docs/workspace-access-token-permissions/)

### Personal app passwords not reviewed

**Detail:** Check under bitbucket.org/account/settings/app-passwords (per-user page, requires that user's own login).

**Affected:** global ([link](https:///))

**Remediation:** Confirm no integration still relies on a legacy App Password, and migrate any that do to a scoped API token.

**References:** [Atlassian: Bitbucket Cloud transitions to API tokens](https://www.atlassian.com/blog/bitbucket/bitbucket-cloud-transitions-to-api-tokens-enhancing-security-with-app-password-deprecation)

### Workspace audit log not reviewed

**Detail:** Check under workspace/settings > Security > Audit log (180-day retention without Atlassian Guard).

**Affected:** global ([link](https:///))

**Remediation:** Review the audit log under Workspace settings > Security > Audit log for unexpected changes during the engagement window.

**References:** [Bitbucket Cloud audit log events](https://support.atlassian.com/bitbucket-cloud/kb/bitbucket-cloud-audit-log-events/)

### Workspace unreachable

**Detail:** Could not fetch workspace (HTTP 403), check token scope.

**Affected:** workspace ([link](https://bitbucket.org/acme-corp/))

**Remediation:** Re-check with sufficient token scope and account permission, then re-run.

</details>

<details>
<summary>⚫ OUT OF SCOPE (2 findings)</summary>

### Org-level SSO/2FA enforcement not checked

**Detail:** Check under admin.atlassian.com > Security > Authentication policies. No Bitbucket workspace-level equivalent.

**Affected:** global ([link](https:///))

**Remediation:** Confirm with the client's Atlassian organization admin whether SSO/2FA is enforced. Requires admin.atlassian.com access outside this engagement's scope.

**References:** [Atlassian: Authentication policy settings](https://support.atlassian.com/security-and-access-policies/docs/authentication-policy-settings-for-your-organizations/)

### SAML IdP configuration not checked

**Detail:** Check under admin.atlassian.com > Security > Identity providers.

**Affected:** global ([link](https:///))

**Remediation:** Confirm with the client's Atlassian organization admin that SAML IdP configuration is correct. Requires admin.atlassian.com access outside this engagement's scope.

**References:** [Atlassian: Authentication policy settings](https://support.atlassian.com/security-and-access-policies/docs/authentication-policy-settings-for-your-organizations/)

</details>
