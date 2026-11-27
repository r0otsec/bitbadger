#!/usr/bin/env python3
"""
BitBadger secrets module. Runs Kingfisher against a Bitbucket Cloud workspace
and folds its findings into BitBadger's own report pipeline, so leaked
secrets show up in the same JSON/Markdown/HTML output as the config findings,
not a separate tool's report you have to read alongside it.

Doesn't reimplement secret scanning. Just runs Kingfisher, translates its
NDJSON output into BitBadger's Finding format, and reuses bitbadger.py's
existing rendering.

Severity comes from Kingfisher's own validation outcome where it has one:
a confirmed-live credential is critical, one Kingfisher actively confirmed
is dead is medium, everything else (pattern matched, not actively verified)
defaults to high.

Kingfisher's schema doesn't include the branch a secret lives on or the
commit message, since it scans git objects/history directly rather than
per-branch. What it does give: repository, file path, line, commit hash,
author, committer, commit date and a direct link to the exact file/line on
bitbucket.org, all of which show up here.

Needs two tokens, not one: BB_TOKEN to list the workspace's repos via the same
Bitbucket REST client bitbadger.py already uses, and KF_BITBUCKET_TOKEN for
Kingfisher to actually clone and scan each one. The repo list isn't handed to
Kingfisher's own `scan bitbucket --workspace` auto-discovery, because
Bitbucket's API returns clone URLs with the account's username embedded
(`https://someuser@bitbucket.org/...`), and Kingfisher's URL parser rejects
any URL with embedded credentials outright. Instead this resolves the repo
list itself and hands Kingfisher a plain `https://bitbucket.org/<ws>/<repo>.git`
per repo, which it accepts.

Usage:
    export BB_TOKEN="<bitbucket api token, same as bitbadger.py>"
    export BB_EMAIL="<only if BB_TOKEN is an email+token Basic auth type>"
    export KF_BITBUCKET_TOKEN="<token kingfisher uses to actually clone>"
    python3 bitbadger_secrets.py scan --workspace <slug> \
        --out secrets-run.json --report secrets-report.md --html secrets-report.html

    # fold an existing bitbadger.py config-audit run into the same report:
    python3 bitbadger_secrets.py scan --workspace <slug> --merge admin-run.json \
        --out combined-run.json --report combined-report.md --html combined-report.html
"""
import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime, timezone

import bitbadger as bb

KINGFISHER_RELEASES_URL = "https://github.com/mongodb/kingfisher/releases"
KINGFISHER_INSTALL_DOCS_URL = "https://github.com/mongodb/kingfisher/blob/main/docs/INSTALLATION.md"


def ensure_kingfisher_installed():
    """Secrets scanning is optional, it's a separate binary bitbadger shells
    out to, not a hard dependency of the base tool. If it's missing, offer to
    install it via whichever package manager is actually available rather
    than silently failing or piping an unsigned install script, Kingfisher's
    own docs are explicit that release artifacts should be verified, so this
    only ever uses a real package manager, never a bare curl-and-run."""
    if shutil.which("kingfisher"):
        return True

    print("[!] kingfisher not found on PATH. This is only needed for 'bitbadger_secrets.py scan'.")

    if shutil.which("brew"):
        answer = input("Install it now with 'brew install kingfisher'? [y/N] ").strip().lower()
        if answer == "y":
            result = subprocess.run(["brew", "install", "kingfisher"])
            if result.returncode == 0:
                return shutil.which("kingfisher") is not None
            print("[!] brew install failed.")
    elif shutil.which("uv"):
        answer = input("Install it now with 'uv tool install kingfisher-bin'? [y/N] ").strip().lower()
        if answer == "y":
            result = subprocess.run(["uv", "tool", "install", "kingfisher-bin"])
            if result.returncode == 0:
                return shutil.which("kingfisher") is not None
            print("[!] uv tool install failed.")

    print(f"[!] Install it yourself from {KINGFISHER_RELEASES_URL}")
    print(f"[!] Full installation guide: {KINGFISHER_INSTALL_DOCS_URL}")
    return False

VERSION = "0.2.0"

OUTCOME_SEVERITY = {
    "verified_active": "critical",
    "verified_inactive": "medium",
}
DEFAULT_SECRET_SEVERITY = "high"

SECRET_REFERENCES = [
    ("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"),
    ("GitHub: Removing sensitive data from a repository", "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"),
]


def list_repo_urls(workspace):
    """Resolve the workspace's repos ourselves via the Bitbucket REST API
    (same client bitbadger.py uses), rather than Kingfisher's own `scan
    bitbucket --workspace` auto-discovery. Bitbucket's API hands back clone
    URLs with the account's username embedded, which Kingfisher's URL parser
    flatly rejects, so we build plain URLs from the repo slugs instead."""
    token = os.environ.get("BB_TOKEN")
    if not token:
        sys.exit("Set BB_TOKEN in the environment first (same token bitbadger.py uses, "
                  "needed here to list the workspace's repos).")
    email = os.environ.get("BB_EMAIL")
    client = bb.BitbucketClient(token, email)
    repos, resp = client.get_paginated(f"repositories/{workspace}")
    if resp.status_code != 200:
        sys.exit(f"Could not list repositories for '{workspace}' (HTTP {resp.status_code}).")
    return [f"https://bitbucket.org/{workspace}/{repo['slug']}.git" for repo in repos]


# kingfisher's own exit code convention (see its docs/USAGE.md): 0/200/205 all
# mean the scan completed and produced a real report, they just also encode
# whether anything was found, so they're not failures. Only 1/2/3 are.
KINGFISHER_SUCCESS_CODES = {0, 200, 205}


def run_kingfisher(workspace):
    urls = list_repo_urls(workspace)
    bb.log_line("info-0", f"{len(urls)} repositories to scan")
    cmd = ["kingfisher", "scan"] + urls + ["--format", "json"]
    bb.log_line("info-0", f"Running kingfisher against {len(urls)} repositories")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in KINGFISHER_SUCCESS_CODES:
        sys.stderr.write(proc.stderr)
        sys.exit(f"kingfisher exited {proc.returncode}")
    return parse_ndjson(proc.stdout)


def parse_ndjson(text):
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            lines.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return lines


def _repo_from_url(url):
    return url.rstrip("/").rsplit("/", 1)[-1]


def _register_secret_check(check_id, rule):
    if check_id in bb.CHECK_REGISTRY:
        return
    bb.CHECK_REGISTRY[check_id] = {
        "severity": DEFAULT_SECRET_SEVERITY,
        "title": rule.get("description") or rule.get("name", check_id),
        "csv_name": f"secrets-{rule.get('name', check_id)}",
        "description": rule.get("description", ""),
        "remediation": (
            "Treat this as a compromised credential. Rotate or revoke it immediately, then "
            "remove it from the repository's git history (git-filter-repo or BFG Repo-Cleaner), "
            "since deleting the current file alone leaves it in history."
        ),
        "references": SECRET_REFERENCES,
    }


MAX_SOURCE_BYTES = 300_000  # skip huge/binary-ish files rather than fetch and parse them
WHOLE_FILE_LINE_LIMIT = 60  # below this, show the whole file instead of a window

ARCHIVE_ZIP_EXTS = (".zip", ".jar", ".war", ".ear", ".apk")
ARCHIVE_TAR_EXTS = (".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")


def _extract_from_archive(archive_bytes, archive_path, inner_path):
    """One member's text out of a zip/tar archive's raw bytes. Matches
    Kingfisher's own `archive_path!inner_path` convention for a file it found
    inside an archive rather than at a real repo path (see its decompress.rs,
    which builds these with format!("{}!{}", archive_path, inner_path))."""
    lower = archive_path.lower()
    try:
        if lower.endswith(ARCHIVE_ZIP_EXTS):
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
                return zf.read(inner_path).decode("utf-8", errors="replace")
        if lower.endswith(ARCHIVE_TAR_EXTS):
            with tarfile.open(fileobj=io.BytesIO(archive_bytes)) as tf:
                member = tf.extractfile(inner_path)
                return member.read().decode("utf-8", errors="replace") if member else None
    except Exception:
        return None
    return None  # unrecognized archive type, nothing we can do with it


def _fetch_file_text(client, workspace, repo_slug, commit_id, path):
    """Raw text for `path` at `commit_id`. Reaches into a zip/tar archive
    first if Kingfisher's path points inside one (archive.jar!inner/path).
    Returns None on any failure, never raises."""
    outer_path, sep, inner_path = path.partition("!")
    url = f"repositories/{workspace}/{repo_slug}/src/{commit_id}/{outer_path}"
    try:
        resp = client.get(url)
    except Exception:
        return None
    if resp.status_code != 200 or len(resp.content) > MAX_SOURCE_BYTES:
        return None
    if sep:
        return _extract_from_archive(resp.content, outer_path, inner_path)
    try:
        return resp.text
    except Exception:
        return None


def fetch_code_context(client, workspace, repo_slug, commit_id, path, line_no, context=2):
    """Source around the finding, fetched from Bitbucket (or from inside an
    archive Kingfisher found it in), so the report shows the actual code
    instead of making someone click through to the commit every time.
    Returns None on any failure (missing file, binary, too large, network
    hiccup), never raises, since a report-enrichment call failing shouldn't
    take the whole scan down.

    For small files (anything under WHOLE_FILE_LINE_LIMIT lines, which covers
    most credential/config files, a GCP service account JSON is ~14 lines),
    this returns the whole file rather than a window around line_no. Kingfisher
    sometimes reports the line as the start of the matched structure (e.g. the
    opening `{` of a JSON credentials file) rather than the line the actual
    secret value sits on a few fields later, so a narrow window around
    line_no can miss the secret entirely on exactly the files this matters
    most for."""
    if not commit_id or not path or not isinstance(line_no, int):
        return None
    text = _fetch_file_text(client, workspace, repo_slug, commit_id, path)
    if text is None:
        return None
    try:
        lines = text.splitlines()
    except Exception:
        return None
    if not lines:
        return None
    if len(lines) <= WHOLE_FILE_LINE_LIMIT:
        start, end = 1, len(lines)
    else:
        start = max(1, line_no - context)
        end = min(len(lines), line_no + context)
    if start > len(lines):
        return None
    return {str(n): lines[n - 1] for n in range(start, end + 1)}


def ingest(result, ndjson_lines, client=None, workspace=None):
    """Turn Kingfisher NDJSON lines into Finding objects on `result`. Pass
    `client`/`workspace` to also fetch a code snippet per finding; omit them
    (e.g. in tests) to skip that enrichment."""
    count = 0
    for obj in ndjson_lines:
        findings = obj.get("findings")
        if not isinstance(findings, list):
            continue
        for item in findings:
            rule = item.get("rule", {})
            finding = item.get("finding", {})
            rule_name = rule.get("name", "unknown-rule")
            check_id = f"secret-{rule_name}"
            _register_secret_check(check_id, rule)

            git = finding.get("git_metadata", {})
            commit = git.get("commit", {})
            file_info = git.get("file", {})
            repo_url = git.get("repository_url", "")
            repo_slug = _repo_from_url(repo_url) if repo_url else "unknown"

            outcome = finding.get("validation", {}).get("outcome")
            severity = OUTCOME_SEVERITY.get(outcome, DEFAULT_SECRET_SEVERITY)

            path = finding.get("path", "?")
            line_no = finding.get("line")
            commit_id = commit.get("id", "")
            commit_short = commit_id[:12]
            # the commit hash goes in the summary, not just evidence, so two
            # genuinely different commits that happen to touch the same
            # file/line don't collide into a single group and silently lose
            # one of their commit metadata rows
            summary = f"{rule.get('description', rule_name)} Found in {path}:{line_no} (commit {commit_short})."

            code = None
            if client is not None and workspace is not None:
                code = fetch_code_context(client, workspace, repo_slug, commit_id, path, line_no, context=2)

            author = commit.get("author", {})
            evidence = json.dumps({
                "commit": commit_short,
                "author": f"{author.get('name', '')} <{author.get('email', '')}>".strip(),
                "date": commit.get("date", ""),
                "url": file_info.get("url") or commit.get("url", ""),
                "confidence": finding.get("confidence", ""),
                "validation": finding.get("validation", {}).get("status", ""),
                "line_no": line_no,
                "code": code,
                "language": finding.get("language", ""),
                # the exact matched text Kingfisher itself flagged, straight from its
                # own output, not dependent on the line-context fetch finding the
                # right spot (a JSON key file can get flagged at line 1, the opening
                # brace, with the actual secret several fields further down)
                "matched": finding.get("snippet", ""),
            })

            bb.add(result, check_id, f"repo:{repo_slug}", summary, evidence, severity=severity)
            count += 1
    return count


def cmd_scan(args):
    global_announce = args.verbose
    bb.LIVE_ANNOUNCE_ENABLED = global_announce
    bb.print_scan_banner()

    if not ensure_kingfisher_installed():
        sys.exit("kingfisher is required for secrets scanning, install it and re-run.")

    if args.merge:
        with open(args.merge) as f:
            prior = json.load(f)
        result = bb.RunResult(
            workspace=prior["workspace"], role=prior["role"],
            started_at=prior["started_at"], raw=prior.get("raw", {}),
            findings=[bb.Finding(**fd) for fd in prior["findings"]],
            interrupted=prior.get("interrupted", False),
        )
        bb.log_line("info-0", f"Merged {len(result.findings)} existing finding(s) from {args.merge}")
    else:
        result = bb.RunResult(workspace=args.workspace, role="secrets-scan",
                               started_at=datetime.now(timezone.utc).isoformat())

    ndjson_lines = run_kingfisher(args.workspace)

    bb.log_line("info-0", "Fetching code context for each finding...")
    code_client = bb.BitbucketClient(os.environ["BB_TOKEN"], os.environ.get("BB_EMAIL"))
    count = ingest(result, ndjson_lines, client=code_client, workspace=args.workspace)
    bb.log_line("info-0", f"kingfisher reported {count} secret finding(s)")

    csv_paths = bb._write_audit_output(result, args.out, args.report, args.html)
    outputs = [args.out, args.report] + ([args.html] if args.html else []) + [str(p) for p in csv_paths.values()]
    bb.log_line("info-0", f"wrote {', '.join(outputs)}")
    bb.print_grouped_findings(result, csv_paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"BitBadger secrets module {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Run kingfisher and fold its findings into a BitBadger report")
    p_scan.add_argument("--workspace", required=True)
    p_scan.add_argument("--merge", help="existing bitbadger.py run JSON to combine with")
    p_scan.add_argument("--out", required=True)
    p_scan.add_argument("--report", required=True)
    p_scan.add_argument("--html")
    p_scan.add_argument("--verbose", action="store_true")
    p_scan.set_defaults(func=cmd_scan)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.stderr.write("\nCancelled.\n")
        sys.exit(130)
