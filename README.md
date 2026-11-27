# BitBadger

A Bitbucket Cloud configuration auditor, built for running the permissions and access-control side of a Bitbucket pentest without clicking through a hundred repositories by hand.

A fully synthetic example report, generated from fictional data via the tool's own rendering pipeline, lives in [`examples/`](examples/). Open [`examples/example-report.html`](examples/example-report.html) in a browser to see what a real run looks like.

## What it does

BitBadger walks a Bitbucket Cloud workspace through its REST API and checks the configuration against a least-privilege baseline. It looks at workspace visibility and membership, project and repository visibility, branch protection and merge checks on every repository's default branch, webhook destinations, deploy keys, pipeline variables, and a handful of response-header and CORS checks on the Bitbucket infrastructure itself. It also keeps a running list of the things that genuinely can't be checked through the API, like SSO enforcement or OAuth consumer scopes, so nothing silently falls through the cracks of an engagement.

It only checks configuration. It never clones a repository or reads its contents, just Bitbucket's own settings about it. Secret scanning and anything that touches actual code is a separate tool's job, run alongside this one.

It never writes anything back to Bitbucket either. Every request it makes is a GET, so it's safe to point at a live workspace mid-engagement, and it's safe to cancel: hit Ctrl+C partway through a sweep and it stops cleanly, writes out whatever it collected up to that point, and marks the report as partial rather than leaving you with a stack trace and nothing to show for the last twenty minutes.

## How it works

You give it a workspace slug and an API token, and it walks every repository the token can see, pulling branch restrictions, webhooks, deploy keys and pipeline configuration for each one. Anything that falls short of a sane baseline, like a default branch with no push restriction, or a webhook pointing at an internal-looking address, gets recorded as a finding with a severity and the repository it came from. Findings affecting the same control across many repositories get grouped into one, with the full list broken out to a CSV if it's too long to show on screen. Everything gets written out as JSON, a short Markdown report you can hand straight to a client or drop into a bigger writeup, and any CSVs that were needed.

The same account is usually tested twice on a real engagement: once while it still holds workspace admin, so BitBadger can see the full configuration, and once after it's downgraded to a standard user, so you can see what actually changes. There's a compare mode built in for exactly that, so you can run the audit, drop the account's privileges, run it again, and get a diff showing anything that stayed reachable that shouldn't have.

## What it checks

Severity isn't picked arbitrarily. Each one is weighed against Atlassian's own Bitbucket Cloud recommendations and, where the finding is really a general security class rather than a Bitbucket-specific setting, against published industry conventions (OWASP, AWS, and SCM security posture tools like Palo Alto Cortex and the OpenSSF SCM Best Practices project). A missing branch restriction, for instance, still requires an attacker to already hold write access to exploit, which is why it sits at medium rather than high, in line with how most of those tools rate it. Every finding in the actual JSON and Markdown output carries the specific reference URL it was weighed against, not just this table.

**Workspace-level**

| Finding | Severity | What it means |
|---|---|---|
| Workspace not private | high | Visibility is wrong at the workspace level |
| Workspace owner count | info | How many members hold Owner permission, worth a look if that's more than it needs to be |
| Public snippet | medium | A snippet is readable by anyone, including people with no Bitbucket account |

**Project-level**

| Finding | Severity | What it means |
|---|---|---|
| Project not private | high | Visibility is wrong at the project level |
| Project-level access key(s) present | info | Grants access to every repository in the project, broader than a single repository's deploy key |

**Repository-level**

| Finding | Severity | What it means |
|---|---|---|
| Repository not private | high | A repository is public when it probably shouldn't be |
| No push restriction on default branch | medium | Anyone with write access can push straight to it, bypassing review. Escalate to high if this branch deploys straight to production with no separate gate |
| Force-push allowed | medium | History on the default branch, including the audit trail, can be rewritten |
| Branch deletion allowed | low | The default branch itself can be deleted |
| No required approvals | medium | Pull requests can merge with zero review. Same production-deploy escalation note applies |
| No default reviewers | low | Nobody specific is on the hook for reviewing changes. Note: Atlassian itself doesn't treat this as an enforced control, the author can remove a default reviewer before raising the PR, so it's worth far less than the required-approvals finding above and shouldn't be reported with the same weight |
| Webhook uses plain HTTP | medium | The webhook payload travels unencrypted |
| Webhook targets a private-looking address | high | Possible SSRF pivot if the URL is ever influenced by user input |
| Webhook targets the cloud metadata address | critical | Points straight at 169.254.169.254, the standard path from SSRF to stolen cloud credentials |
| Deploy keys present | info | Not a finding by itself, just worth confirming they're still needed |
| Pipeline variable looks sensitive but isn't secured | high | A token, key or password-shaped variable name with the secured flag off, meaning it prints in plaintext in build logs. Name-pattern match only, confirm manually |

**Infrastructure** (Atlassian's own, informational only, nothing a client can fix)

| Finding | Severity | What it means |
|---|---|---|
| Missing security headers | info | HSTS, CSP, X-Frame-Options and so on, checked against Atlassian's own infrastructure |
| Wildcarded CORS | low | Access-Control-Allow-Origin set to * |
| Server header discloses infrastructure | info | What's actually serving the response |

**Checked, but not over the API** (no REST endpoint exists for any of these, confirmed, not assumed, see the next section)

- IP allowlist
- OAuth consumers
- Installed/marketplace apps
- Access token inventory (repository, project and workspace level)
- Personal app passwords
- Workspace audit log
- Workspace SSH keys

**Explicitly out of scope**, flagged rather than silently skipped, since plenty of engagements only grant Bitbucket workspace access and not the wider Atlassian org:

- Org-level SSO/2FA enforcement (needs admin.atlassian.com)
- SAML identity provider configuration (needs admin.atlassian.com)

Secrets committed into a repository's code or history (AWS/GCP keys, private keys, generic credentials in a connection string, and so on) are a separate concern entirely, handled by `bitbadger_secrets.py` via Kingfisher, covered later in this document, not part of the configuration checks above.

Every API call BitBadger makes on your behalf is also checked for whether it actually succeeded. A handful of endpoints (branch restrictions, default reviewers, webhooks, deploy keys, pipeline config) explicitly distinguish "the token was denied access" from "the endpoint returned a genuinely empty result", and record the former as its own manual-severity finding rather than silently reporting a clean result for the wrong reason. This matters most on a standard-user run, where you actually want to know which endpoints got refused, since that's the proof least privilege is holding, not an absence of findings.

## Installation

Needs Python 3.9 or newer and the requests library.

```
pip install requests openpyxl
```

openpyxl is only needed if you're also using the checklist importer described below.

Keep the `assets/` folder next to `bitbadger.py` when you copy this somewhere, it holds the terminal banners. If it's ever missing, the tool still runs fine and just falls back to a plain one-line banner instead.

## Usage

Set your token and run it against the workspace:

```
export BB_TOKEN="your-api-token"
export BB_EMAIL="you@example.com"   # only needed for email+token Basic auth

python3 bitbadger.py audit --workspace your-workspace --role admin \
    --out admin-run.json --report admin-report.md --html admin-report.html
```

`--html` is optional. Drop it and you just get the JSON and Markdown.

Once the account has been downgraded to a standard user, run it again with the other role so you get a second data point:

```
python3 bitbadger.py audit --workspace your-workspace --role standard \
    --out standard-run.json --report standard-report.md
```

Then diff the two to see what a standard user could still reach:

```
python3 bitbadger.py compare --admin admin-run.json --standard standard-run.json \
    --report diff-report.md
```

## Full help output

```
$ python3 bitbadger.py --help

[badger ASCII banner]

usage: bitbadger.py [-h] [--version] {audit,compare} ...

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

positional arguments:
  {audit,compare}
    audit          Run the config sweep for one credential/role
    compare        Diff an admin run against a post-downgrade standard run

options:
  -h, --help       show this help message and exit
  --version
```

```
$ python3 bitbadger.py audit --help

usage: bitbadger.py audit [-h] --workspace WORKSPACE --role {admin,standard}
                          --out OUT --report REPORT [--html HTML] [--verbose]

options:
  -h, --help            show this help message and exit
  --workspace WORKSPACE
  --role {admin,standard}
  --out OUT             raw JSON output path
  --report REPORT       markdown report output path
  --html HTML           optional HTML report output path
  --verbose             show per-repository progress and live critical/high
                        call-outs as they're found, instead of just a grouped
                        summary at the end
```

```
$ python3 bitbadger.py compare --help

usage: bitbadger.py compare [-h] --admin ADMIN --standard STANDARD
                            --report REPORT

options:
  -h, --help           show this help message and exit
  --admin ADMIN
  --standard STANDARD
  --report REPORT
```

```
$ python3 bitbadger_secrets.py scan --help

usage: bitbadger_secrets.py scan [-h] --workspace WORKSPACE [--merge MERGE]
                                 --out OUT --report REPORT [--html HTML]
                                 [--verbose]

options:
  -h, --help            show this help message and exit
  --workspace WORKSPACE
  --merge MERGE         existing bitbadger.py run JSON to combine with
  --out OUT
  --report REPORT
  --html HTML
  --verbose
```

```
$ python3 bitbadger-import.py --help

usage: bitbadger-import.py [-h] [--version] --checklist CHECKLIST --out OUT
                           [--run RUN] [--no-org-admin-access] [--force]

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  --checklist CHECKLIST
  --out OUT
  --run RUN             bitbadger.py JSON output file, repeatable
  --no-org-admin-access
                        Mark every row that depends on admin.atlassian.com as
                        out of scope
  --force               Overwrite cells that already have a value
```

## Browser-based evidence sweeps (optional)

A handful of settings genuinely have no REST API at all, not a missing scope, not a permission issue, Bitbucket Cloud just doesn't expose them over the API. This is confirmed, not assumed: there's an [open, unresolved Atlassian feature request](https://jira.atlassian.com/browse/BCLOUD-23192) asking for exactly this. The gap covers:

- Repository, project and workspace **access tokens**
- Workspace-level **SSH keys** (the workspace equivalent of a repository deploy key)

For those, the only way to actually confirm the real state is to look at the page itself, so this family of scripts drives a real, logged-in browser (Selenium + Chromium) instead of the API. None of them write anything, they only navigate and take screenshots, same read-only principle as the rest of the tool. They're also completely optional: `bitbadger.py` and `bitbadger_secrets.py` don't import or depend on any of this.

**Extra requirements**, only needed for this family:

```
pip install selenium
```

Plus a Chromium (or Chrome) binary and matching `chromedriver` on your system. On Debian/Kali-family systems:

```
sudo apt install chromium chromium-driver
```

Adjust `CHROMEDRIVER_PATH` / `CHROMIUM_PATH` near the top of each script if yours live somewhere else, they're intentionally not autodetected, since Selenium's own autodetection (Selenium Manager) doesn't reliably find system packages on every distro.

### 1. Log in once

```
python3 bb_login.py --out bb-session.json
```

Opens a real, visible Chromium window. You log in yourself, password, SSO, 2FA, whatever the account needs, then press Enter in the terminal once you're in. It saves the session cookies to a local file and never sees or handles your credentials itself. Re-run this whenever the saved session expires, and run it again under the standard-user account once the engagement account has been downgraded, so you have a session for each role.

### 2. Sweep access tokens and keys

```
python3 bb_token_sweep.py --workspace your-workspace \
    --bb-token-file your-token-file --out access-tokens-run.json \
    --report access-tokens-report.md --html access-tokens-report.html
```

Checks every repository's and every project's access-tokens page, plus the workspace's own access-tokens and SSH-keys pages. Detection is deliberately conservative: a page is only marked "confirmed empty" when it matches the exact empty-state text byte for byte. Anything else is flagged for manual review with a full screenshot attached, rather than guessed at, since a false "empty" here is a worse failure than an extra thing to check by hand. Feeds straight into the same JSON/Markdown/HTML report pipeline as everything else.

### 3. Screenshot evidence for existing findings

Two more scripts turn an existing `bitbadger.py` run's findings into visual evidence, reusing the exact repos/checks that run already flagged rather than re-deciding anything:

```
python3 bb_branch_screenshots.py --workspace your-workspace --source-run admin-run.json \
    --out branch-evidence-run.json --report branch-evidence-report.md --html branch-evidence-report.html

python3 bb_default_reviewers_screenshots.py --workspace your-workspace \
    --out default-reviewers-run.json --report default-reviewers-report.md --html default-reviewers-report.html

python3 bb_deploy_key_screenshots.py --workspace your-workspace --source-run admin-run.json \
    --out deploy-key-screenshots
```

The branch-restrictions page shows push restriction, force-push, delete protection and required-approvals state all together, so one screenshot per affected repository covers four separate findings at once.

### 4. Confirm the standard-user downgrade actually holds

```
python3 bb_access_check.py --workspace your-workspace --session bb-session-standard.json \
    --out access-check-run.json --report access-check-report.md --html access-check-report.html
```

Run this with the **standard** account's session (from step 1, logged in after the downgrade). It visits the same admin-only pages the token sweep already confirmed as admin, and checks whether the standard account is actually denied, a redirect or explicit denial wording counts as "blocked"; anything else is flagged high-severity for manual review rather than assumed safe. This is the practical, UI-side version of what `bitbadger.py compare` already does at the API level, both exist because an engagement usually needs to show the boundary holds from both angles.

## Checklist importer

If you're tracking findings in a spreadsheet (BitBadger was built alongside a Bitbucket Cloud security review checklist with one row per control), the importer will take a JSON run and drop the evidence straight into the matching rows instead of you copying it over by hand.

```
python3 bitbadger-import.py \
    --checklist "Bitbucket Cloud Security Review Checklist.xlsx" \
    --out "Bitbucket Cloud Security Review Checklist - filled.xlsx" \
    --run admin-run.json --run standard-run.json \
    --no-org-admin-access
```

The `--no-org-admin-access` flag marks every row that depends on admin.atlassian.com as out of scope, which is the common case when a client has only granted Bitbucket workspace access. It never overwrites a cell that's already been filled in by hand unless you pass `--force`, so running it again later after you've annotated things manually is safe.

## What a run looks like

By default BitBadger runs quietly: a banner, a one-line progress indicator that updates in place, and a structured summary at the end. The headline count is **distinct findings**, not raw instances, so 87 repos missing the same push restriction is reported as one finding affecting 87 repositories, not 87 separate findings. Each one renders as its own labeled block, not a single run-on line.

Severity always maps to the same color, regardless of what a given run happens to contain: **critical is dark purple, high is red, medium is orange, low is yellow, info is grey**. These are fixed 24-bit true-color codes, not the 16-color ANSI approximations most terminal tools use, so medium actually reads as orange rather than another shade of yellow. Field labels (`Detail:`, `Affected:`, `Remediation:`, `Reference:`) get their own consistent blue, separate from the severity colors, so they read as structure rather than content.

```
$ python3 bitbadger.py audit --workspace example-workspace --role admin --out admin-run.json --report admin-report.md

[badger ASCII banner, bright green eyes and all]

25-11-2026 11:31  info-0  bitbadger  Starting audit of workspace 'example-workspace' as role=admin
25-11-2026 11:31  info-0  bitbadger  94 repositories visible to this token
scanning (94/94) independent-analytics-helper
25-11-2026 11:34  info-0  bitbadger  Completed audit, wrote admin-run.json, admin-report.md, repositories-without-push-restriction.csv

────────────────────────────────────────────────────────────────
 RESULTS for example-workspace (admin)
────────────────────────────────────────────────────────────────

● MEDIUM (4 findings)                      [orange]

  ● No push restriction on the default branch
    Detail:      No push restriction on the default branch. Anyone with write access can push directly, bypassing code review entirely.
    Affected:    87 repositories: blogs-project, blogs-plugin-saml2, blogs-utility-scripts, blogs-plugin-bulk-add-users, blogs-plugin-search-attachments, +82 more
    Full list:   repositories-without-push-restriction.csv
    Remediation: Add a branch restriction on the default branch (and any release branches) limiting push access to a designated maintainers group, under Repository settings > Branch restrictions.
    Reference:   Bitbucket Cloud: Configure a project's branch restrictions: https://support.atlassian.com/bitbucket-cloud/docs/configure-a-projects-branch-restrictions/
  ...

────────────────────────────────────────────────────────────────
 TOTAL: 8 distinct findings    ● HIGH: 1  ● MEDIUM: 4  ● LOW: 2  ● INFO: 1
────────────────────────────────────────────────────────────────
```

(`●` above stands in for whatever severity color that line actually renders in, can't show real ANSI color in a Markdown code block.)

When a finding affects more than 5 resources, the full list (not just the first 5 shown on screen) gets written out to its own CSV next to the JSON and Markdown report, named for what it contains (`repositories-without-push-restriction.csv`, `webhooks-targeting-internal-addresses.csv`, and so on). Built to be usable straight in a pentest report, not just a dump of repo names. Each row has:

| Column | Content |
|---|---|
| `resource` | The affected repo/project/snippet name |
| `link` | A direct URL to it on bitbucket.org |
| `finding` | The finding's title |
| `risk` | Severity, upper case |
| `description` | What the finding actually means |
| `remediation` | The specific fix |
| `references` | Supporting docs/articles, semicolon-separated |
| `details` | Whatever per-instance extra didn't fit the grouped summary (e.g. the actual branch name) |

The capped preview in the terminal/report still shows a handful of names so you're not left wondering what's in the file.

The Markdown report mirrors the terminal output rather than being a flat dump: each severity is a collapsible `<details>` section (GitHub, GitLab and most Markdown viewers render these as an expand/collapse disclosure triangle), open by default for critical/high so the worst stuff is visible immediately, collapsed for medium/low/info/manual so the rest doesn't bury it. Inside, each finding gets the same Detail/Affected/Remediation/Reference fields as the terminal.

Pass `--verbose` to see it work through each repository on its own line and call out every critical/high finding live, with full detail fields and its reference, the moment it's found, instead of waiting for the summary at the end. Everything is written to the JSON, Markdown report and any CSVs either way, `--verbose` only changes what prints to the terminal while it runs.

Hit Ctrl+C at any point and it cancels cleanly: no stack trace, whatever it had collected gets written out, and both the report and the terminal summary say plainly that the run was cancelled partway through.

## HTML report

Pass `--html` on `audit` to also get a single self-contained HTML file with the same data as the Markdown report, built for someone to actually sit and read rather than grep through. Layout is a sidebar on the left (search box, severity checkboxes with live counts, expand/collapse all) and the findings on the right as collapsible cards, open by default for critical/high. Copy-to-clipboard on long resource lists and a "+N more" toggle instead of dumping 90 repo names on screen at once.

No external fonts, scripts or stylesheets, it's one file with everything inline, so it opens fine offline and there's nothing for a client's network to block. There's also nothing GPL in it: the general idea (filterable cards, dark/light toggle, collapsible details) is the same shape as what tools like trufflehog3 do, but all the HTML/CSS/JS here is written fresh for BitBadger, since trufflehog3 itself is GPLv2 and copying its actual template would drag that license onto this file.

## Secrets module (v2)

`bitbadger_secrets.py` runs [Kingfisher](https://github.com/mongodb/kingfisher) against a workspace and folds its findings into the same JSON/Markdown/HTML pipeline as the config auditor, so a leaked AWS key and a missing branch restriction show up in one report instead of two. It doesn't reimplement secret scanning, it shells out to Kingfisher and translates what comes back.

This is entirely optional. Kingfisher is a separate binary, not a Python dependency, and `bitbadger.py` itself never imports or requires it. If you only want the configuration audit, ignore `bitbadger_secrets.py` completely and nothing about it gets in your way.

If you do run it and Kingfisher isn't on your PATH, it won't just crash: it detects this, tells you it's missing, and offers to install it there and then via whichever package manager it finds (`brew` or `uv`), asking for an explicit yes first. It never pipes a curl script into a shell, Kingfisher's own install docs are explicit about verifying release artifacts, so the only automated path here goes through a real package manager. If neither is available, it prints the releases page and installation guide and exits cleanly instead of failing on a missing binary.

```
export KF_BITBUCKET_TOKEN="your-kingfisher-token"
python3 bitbadger_secrets.py scan --workspace your-workspace \
    --out secrets-run.json --report secrets-report.md --html secrets-report.html
```

Severity comes from Kingfisher's own validation where it has one: a credential Kingfisher actively confirmed is still live comes in as critical, one it confirmed is dead comes in as medium, everything else (pattern matched, not actively verified) defaults to high. Each finding shows the repository, file and line, plus a small metadata row with the commit author, short commit hash, commit date, Kingfisher's validation status, and a direct link to that exact line on bitbucket.org.

Worth knowing: Kingfisher scans git objects and history directly rather than per-branch, so its findings don't carry a branch name or the commit message, those two fields just aren't in its output. Everything else (author, hash, date, link) is real Kingfisher data, not reconstructed.

To get one combined report instead of two separate runs, pass `--merge` with an existing `bitbadger.py audit` JSON output:

```
python3 bitbadger_secrets.py scan --workspace your-workspace --merge admin-run.json \
    --out combined-run.json --report combined-report.md --html combined-report.html
```

## Scope and safety

This is read-only and will never push, delete or modify anything in a workspace, but that doesn't mean it's fine to point at anything. Only run it against a workspace you have written authorization to test. The token you give it should be scoped no wider than it needs to be for the engagement, and if you're testing a standard user's access specifically, make sure the account has actually been downgraded before you call that run "standard".

## Status

Built for Bitbucket Cloud specifically. It doesn't know anything about Bitbucket Server or Data Center, and the checks it runs reflect what the Cloud REST API actually exposes rather than every control in the checklist. New checks get added as engagements turn up new things worth automating.

## License

Internal tool, not currently licensed for outside use or redistribution.
