<div align="center">

<img src="assets/social/bitbadger-header.png" alt="BitBadger" width="900" />

### BitBadger

<small><i>Sniffs out Bitbucket misconfigurations.</i></small>

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-Proprietary-22c55e?style=flat-square)](#license)
[![Status](https://img.shields.io/badge/Status-Active-f59e0b?style=flat-square)](#status)

A Bitbucket Cloud configuration auditor for the permissions/access-control side of a pentest, without clicking through a hundred repositories by hand.

<br/>

</div>

---

## What it does

Walks a Bitbucket Cloud workspace over its REST API and checks the config against a least-privilege baseline: workspace/project/repo visibility, branch protections, webhooks, deploy keys, pipeline variables, and infra headers. A browser-driven sibling (below) covers the handful of settings Bitbucket's API doesn't expose at all.

Read-only. Every request is a GET, nothing it does can change the workspace. A separate tool, `bitbadger_secrets.py`, handles secrets-in-code via Kingfisher; the core auditor never clones or reads a repo's contents.

## How it works

Give it a workspace slug and a token, it walks every repo the token can see and records anything short of baseline as a finding with a severity. Findings affecting many repos group into one entry with a CSV breakout. Same account usually gets run twice, once as admin, once downgraded to standard, with `compare` diffing the two.

```bash
export BB_TOKEN="your-api-token"
python3 bitbadger.py audit --workspace your-workspace --role admin \
    --out admin-run.json --report admin-report.md --html admin-report.html
```

## What it checks

**Workspace** - visibility, owner count, public snippets
**Project** - visibility, project-level access keys
**Repository** - visibility, branch restrictions (push/force-push/delete/approvals), default reviewers, webhook destinations (HTTP/internal/metadata-address), deploy keys, unsecured pipeline variables
**Infra** - missing security headers, wildcarded CORS, server header disclosure (Atlassian's own infra, informational)
**Manual, not over the API** - IP allowlist, OAuth consumers, installed apps, access tokens, app passwords, audit log, workspace SSH keys (no REST endpoint exists for any of these, see [BCLOUD-23192](https://jira.atlassian.com/browse/BCLOUD-23192))
**Out of scope** - org-level SSO/2FA and SAML (needs admin.atlassian.com, not Bitbucket workspace access)

Every finding carries its own severity, remediation and reference URL in the output, full detail lives in `examples/example-report.md`.

## Installation

```bash
git clone https://github.com/r0otsec/bitbadger.git
cd bitbadger
pip install requests openpyxl
python3 bitbadger.py --help
```

`openpyxl` is only needed for the checklist importer. Keep `assets/` next to `bitbadger.py`, it holds the terminal banners (missing is fine, falls back to plain text).

## Usage

```
usage: bitbadger.py audit [-h] --workspace WORKSPACE --role {admin,standard}
                          --out OUT --report REPORT [--html HTML] [--verbose]
```

```bash
# admin pass
python3 bitbadger.py audit --workspace your-workspace --role admin \
    --out admin-run.json --report admin-report.md

# after downgrading the account
python3 bitbadger.py audit --workspace your-workspace --role standard \
    --out standard-run.json --report standard-report.md

# diff the two
python3 bitbadger.py compare --admin admin-run.json --standard standard-run.json \
    --report diff-report.md
```

## What a run looks like

```
25-11-2026 11:31  info-0  bitbadger  Starting audit of workspace 'example-workspace' as role=admin
25-11-2026 11:31  info-0  bitbadger  94 repositories visible to this token
scanning (94/94) independent-analytics-helper
25-11-2026 11:34  info-0  bitbadger  Completed audit, wrote admin-run.json, admin-report.md

────────────────────────────────────────────────────────────────
 RESULTS for example-workspace (admin)
────────────────────────────────────────────────────────────────

● MEDIUM (4 findings)

  ● No push restriction on the default branch
    Detail:      Anyone with write access can push directly, bypassing code review.
    Affected:    87 repositories: ...
    Remediation: Add a branch restriction under Repository settings > Branch restrictions.
  ...

 TOTAL: 8 distinct findings    ● HIGH: 1  ● MEDIUM: 4  ● LOW: 2  ● INFO: 1
```

Severity is fixed 24-bit color regardless of a run's contents: critical dark purple, high red, medium orange, low yellow, info grey. `--html` gives a single self-contained HTML file with a filterable sidebar and collapsible findings instead, see [`examples/example-report.html`](examples/example-report.html). Ctrl+C mid-run writes out whatever it has and marks the report partial.

## Secrets scanning (optional)

```bash
export KF_BITBUCKET_TOKEN="your-kingfisher-token"
python3 bitbadger_secrets.py scan --workspace your-workspace --merge admin-run.json \
    --out combined-run.json --report combined-report.md --html combined-report.html
```

Runs [Kingfisher](https://github.com/mongodb/kingfisher) and folds its findings into the same pipeline, complete with syntax-highlighted code context. Entirely optional, `bitbadger.py` never imports it. Missing Kingfisher gets detected and offered an install via `brew`/`uv`, never a piped curl script.

## Browser-based evidence sweeps (optional)

Access tokens and workspace SSH keys have no REST API at all. This family drives a real logged-in Chromium (Selenium) instead:

```bash
pip install selenium   # plus a chromium + chromedriver on your system

python3 bb_login.py --out bb-session.json                    # log in once, yourself
python3 bb_token_sweep.py --workspace your-workspace ...      # access tokens/keys, all 3 levels
python3 bb_branch_screenshots.py --workspace your-workspace --source-run admin-run.json ...
python3 bb_default_reviewers_screenshots.py --workspace your-workspace ...
python3 bb_deploy_key_screenshots.py --workspace your-workspace --source-run admin-run.json ...
python3 bb_access_check.py --workspace your-workspace --session bb-session-standard.json ...
```

All optional, all read-only, all feed into the same JSON/Markdown/HTML pipeline. `bb_access_check.py` confirms a standard-user downgrade actually blocks the admin-only pages, the UI-side version of `compare`.

## Checklist importer

```bash
python3 bitbadger-import.py --checklist "checklist.xlsx" --out "checklist-filled.xlsx" \
    --run admin-run.json --run standard-run.json --no-org-admin-access
```

Drops a JSON run's evidence into a Bitbucket security review checklist spreadsheet. Never overwrites a filled cell unless `--force`.

## Safety

Read-only by design, but that's not a substitute for authorization. Only run this against a workspace you're authorized to test, with a token scoped no wider than the engagement needs.

## Status

Built for Bitbucket Cloud specifically, not Server/Data Center. New checks get added as engagements turn up new things worth automating.

## License

Proprietary, not currently licensed for outside use or redistribution.
