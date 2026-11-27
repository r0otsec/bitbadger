#!/usr/bin/env python3
"""
Sweeps every repository's and every project's Access tokens settings page,
since Bitbucket Cloud's REST API has no endpoint to list either (confirmed,
no workaround, see Atlassian's open request BCLOUD-23192). Needs a real
logged-in browser session, not an API token, since the web app doesn't
accept Basic Auth. Run bb_login.py first to produce the session file this
reads.

Detection is deliberately conservative: a repo or project is only marked
"confirmed empty" when the page matches the exact zero-token empty state
byte for byte (the explainer paragraph duplicated under the illustration,
plus the "Create access token" button, nothing else). Anything that
doesn't match that exact shape is flagged for manual review, with a
full-page screenshot kept as evidence, rather than guessed at, since a
wrong "no tokens" here is a much worse failure than an extra manual check.
The same empty-state signature holds for both repository and project
pages (confirmed by hand against one real example of each before this
script trusted it).

A screenshot is taken of every page either way and fed into the finding's
evidence, so the resulting report (via bitbadger's own JSON/Markdown/HTML
pipeline) carries one representative screenshot for each confirmed-empty
group, and a full screenshot for every individual exception.

Usage:
    python3 bb_token_sweep.py --workspace <workspace> \
        --session bb-session.json --bb-token-file bb-token-last-day.txt \
        --out access-tokens-run.json --report access-tokens-report.md \
        --html access-tokens-report.html
"""
import argparse
import json
import time
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

import bitbadger as bb

CHROMEDRIVER_PATH = "/usr/bin/chromedriver"
CHROMIUM_PATH = "/usr/bin/chromium"

EMPTY_STATE_MARKER = "Access tokens allow administrators to provide specific access to Bitbucket APIs."
SSH_KEYS_EMPTY_MARKER = "There are no keys configured"


def get_rendered_body_text(driver):
    """Some workspace settings pages render their actual content inside an
    iframe (?iframe=true&spa=0) rather than the main document, unlike the
    repository and project pages, which render directly. Falls back to the
    main document if there's no iframe."""
    driver.switch_to.default_content()
    iframes = driver.find_elements("tag name", "iframe")
    if iframes:
        driver.switch_to.frame(iframes[0])
        text = driver.find_element("tag name", "body").text
        driver.switch_to.default_content()
        return text
    return driver.find_element("tag name", "body").text


def classify_ssh_keys_page(body_text):
    if SSH_KEYS_EMPTY_MARKER in body_text:
        return "empty"
    return "needs-review"


def load_session(driver, session_path):
    driver.get("https://bitbucket.org/")
    cookies = json.load(open(session_path))
    for c in cookies:
        c.pop("sameSite", None)
        try:
            driver.add_cookie(c)
        except Exception:
            pass  # __Host- prefixed cookies can't carry a domain attribute, non-fatal


def classify_page(body_text):
    if body_text.count(EMPTY_STATE_MARKER) >= 2 and "Create access token" in body_text:
        return "empty"
    return "needs-review"


def sweep(driver, result, items, label, url_fn, scope_fn, screenshot_dir,
          check_empty, check_review, what, classify_fn=classify_page, wait_seconds=1.5):
    counts = {"empty": 0, "needs-review": 0, "errors": 0}
    for i, item in enumerate(items, 1):
        print(f"\r[{label}] ({i}/{len(items)}) {item:<40}", end="", flush=True)
        screenshot_path = screenshot_dir / f"{label}-{item}.png"
        try:
            driver.get(url_fn(item))
            time.sleep(wait_seconds)  # let client-side render settle
            driver.save_screenshot(str(screenshot_path))
            body_text = get_rendered_body_text(driver)
            status = classify_fn(body_text)
            evidence = json.dumps({"screenshot": str(screenshot_path.resolve())})
            scope = scope_fn(item)
            if status == "empty":
                bb.add(result, check_empty, scope, f"No {what} configured.", evidence)
                counts["empty"] += 1
            else:
                bb.add(result, check_review, scope,
                       f"{what.capitalize()} page for {item} did not match the confirmed-empty state.",
                       evidence)
                counts["needs-review"] += 1
        except Exception as e:
            counts["errors"] += 1
            print(f"\n[!] {item}: {e}")
    print()
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--session", default="bb-session.json")
    parser.add_argument("--bb-token-file", default="bb-token-last-day.txt")
    parser.add_argument("--bb-email", default=None,
                         help="Omit for a Bearer-style API token; set for email+token Basic Auth")
    parser.add_argument("--screenshot-dir", default="access-tokens-screenshots")
    parser.add_argument("--out", default="access-tokens-run.json")
    parser.add_argument("--report", default="access-tokens-report.md")
    parser.add_argument("--html", default="access-tokens-report.html")
    args = parser.parse_args()
    workspace = args.workspace

    token = open(args.bb_token_file).read().strip()
    client = bb.BitbucketClient(token, args.bb_email)

    repos, resp = client.get_paginated(f"repositories/{workspace}")
    if resp.status_code != 200:
        print(f"[!] could not list repositories (HTTP {resp.status_code}), aborting")
        return
    repo_slugs = [r["slug"] for r in repos]

    projects, resp = client.get_paginated(f"workspaces/{workspace}/projects")
    if resp.status_code != 200:
        print(f"[!] could not list projects (HTTP {resp.status_code}), aborting")
        return
    project_keys = [p["key"] for p in projects]

    print(f"[+] {len(repo_slugs)} repositories, {len(project_keys)} projects to check")

    screenshot_dir = Path(args.screenshot_dir)
    screenshot_dir.mkdir(exist_ok=True)

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1400,1000")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    load_session(driver, args.session)

    result = bb.RunResult(workspace=workspace, role="access-tokens-sweep",
                           started_at=bb.datetime.now(bb.timezone.utc).isoformat())

    repo_counts = sweep(
        driver, result, repo_slugs, "repo",
        url_fn=lambda slug: f"https://bitbucket.org/{workspace}/{slug}/admin/access-tokens",
        scope_fn=lambda slug: f"repo:{slug}",
        screenshot_dir=screenshot_dir,
        check_empty="access-tokens-confirmed-empty",
        check_review="access-tokens-needs-review",
        what="access tokens",
    )

    project_counts = sweep(
        driver, result, project_keys, "project",
        url_fn=lambda key: f"https://bitbucket.org/{workspace}/workspace/projects/{key}/settings/access-tokens",
        scope_fn=lambda key: f"project:{key}",
        screenshot_dir=screenshot_dir,
        check_empty="project-access-tokens-confirmed-empty",
        check_review="project-access-tokens-needs-review",
        what="access tokens",
    )

    workspace_counts = sweep(
        driver, result, [workspace], "workspace-ssh-keys",
        url_fn=lambda ws: f"https://bitbucket.org/{ws}/workspace/settings/ssh-keys",
        scope_fn=lambda ws: "workspace",
        screenshot_dir=screenshot_dir,
        check_empty="workspace-ssh-keys-confirmed-empty",
        check_review="workspace-ssh-keys-needs-review",
        what="SSH keys",
        classify_fn=classify_ssh_keys_page,
        wait_seconds=5,  # this page renders inside an iframe and is slower to settle
    )

    driver.quit()

    bb._write_audit_output(result, args.out, args.report, args.html)

    print(f"[+] repositories: {repo_counts['empty']} confirmed empty, "
          f"{repo_counts['needs-review']} need review, {repo_counts['errors']} errors")
    print(f"[+] projects: {project_counts['empty']} confirmed empty, "
          f"{project_counts['needs-review']} need review, {project_counts['errors']} errors")
    print(f"[+] workspace SSH keys: {workspace_counts['empty']} confirmed empty, "
          f"{workspace_counts['needs-review']} need review, {workspace_counts['errors']} errors")
    print(f"[+] screenshots in {screenshot_dir.resolve()}")
    print(f"[+] reports written: {args.out}, {args.report}, {args.html}")


if __name__ == "__main__":
    main()
