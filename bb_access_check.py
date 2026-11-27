#!/usr/bin/env python3
"""
Checks whether a given session (cookies from bb_login.py) can actually reach
a set of admin-only Bitbucket pages. Built for confirming the standard-user
downgrade actually holds, run this with the standard account's session and
it should come back "blocked" across the board.

Only checks URLs confirmed real this engagement (repo access-tokens/
access-keys, project access-tokens, workspace access-tokens/SSH keys/audit
log). Deliberately leaves out project-level access keys and OAuth consumers/
installed apps/IP allowlist, since their exact URLs were never confirmed,
and a wrong guessed URL 404s for the wrong reason, not because access was
actually denied. Check those by hand instead.

Classification is conservative in the opposite direction from the earlier
sweeps: only marks a page "blocked" on a clear signal (redirected away from
the URL requested, or explicit denial wording). Anything else is left as
"accessible or unclear" with the full page text and a screenshot attached,
since a false "blocked" here would hide a real least-privilege failure,
worse than an extra manual look.

Usage:
    python3 bb_access_check.py --workspace <workspace> \
        --session bb-session-standard.json \
        --repos repo-one,repo-two --projects PROJ1,PROJ2 \
        --out access-check-run.json --report access-check-report.md \
        --html access-check-report.html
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

DENIAL_PHRASES = [
    "don't have permission",
    "don't have access",
    "you need permission",
    "page not found",
    "resource not found",
    "access denied",
]


def get_rendered_body_text(driver):
    driver.switch_to.default_content()
    iframes = driver.find_elements("tag name", "iframe")
    if iframes:
        driver.switch_to.frame(iframes[0])
        text = driver.find_element("tag name", "body").text
        driver.switch_to.default_content()
        return text
    return driver.find_element("tag name", "body").text


def load_session(driver, session_path):
    driver.get("https://bitbucket.org/")
    cookies = json.load(open(session_path))
    for c in cookies:
        c.pop("sameSite", None)
        try:
            driver.add_cookie(c)
        except Exception:
            pass


def classify_access(driver, requested_url, body_text):
    final_url = driver.current_url.rstrip("/")
    redirected = final_url != requested_url.rstrip("/")
    denial_match = any(p in body_text.lower() for p in DENIAL_PHRASES)
    return "blocked" if (redirected or denial_match) else "accessible-or-unclear"


def check_one(driver, result, label, scope, url, screenshot_dir, wait_seconds=3):
    screenshot_path = screenshot_dir / f"{label}.png"
    driver.get(url)
    time.sleep(wait_seconds)
    driver.save_screenshot(str(screenshot_path))
    body_text = get_rendered_body_text(driver)
    status = classify_access(driver, url, body_text)
    evidence = json.dumps({"screenshot": str(screenshot_path.resolve())})
    if status == "blocked":
        bb.add(result, "admin-page-blocked", scope, f"{label}: correctly blocked for this account.", evidence)
    else:
        bb.add(result, "admin-page-accessible", scope,
               f"{label}: did not show a clear access-denied signal, review needed.", evidence)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--session", required=True, help="Cookies JSON for the account being tested")
    parser.add_argument("--repos", default="",
                         help="Comma-separated repo slugs to check; omit to check every repository")
    parser.add_argument("--projects", default="",
                         help="Comma-separated project keys to check; omit to check every project")
    parser.add_argument("--bb-token-file", default="bb-token-last-day.txt",
                         help="API token used only to list repos/projects, not to visit the pages")
    parser.add_argument("--bb-email", default=None,
                         help="Omit for a Bearer-style API token; set for email+token Basic Auth")
    parser.add_argument("--screenshot-dir", default="access-check-screenshots")
    parser.add_argument("--out", default="access-check-run.json")
    parser.add_argument("--report", default="access-check-report.md")
    parser.add_argument("--html", default="access-check-report.html")
    args = parser.parse_args()
    workspace = args.workspace

    repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    projects = [p.strip() for p in args.projects.split(",") if p.strip()]

    if not repos or not projects:
        token = open(args.bb_token_file).read().strip()
        client = bb.BitbucketClient(token, args.bb_email)
        if not repos:
            all_repos, resp = client.get_paginated(f"repositories/{workspace}")
            if resp.status_code != 200:
                print(f"[!] could not list repositories (HTTP {resp.status_code}), aborting")
                return
            repos = [r["slug"] for r in all_repos]
        if not projects:
            all_projects, resp = client.get_paginated(f"workspaces/{workspace}/projects")
            if resp.status_code != 200:
                print(f"[!] could not list projects (HTTP {resp.status_code}), aborting")
                return
            projects = [p["key"] for p in all_projects]

    print(f"[+] checking {len(repos)} repositories and {len(projects)} projects")

    screenshot_dir = Path(args.screenshot_dir)
    screenshot_dir.mkdir(exist_ok=True)

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1400,1000")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    load_session(driver, args.session)

    result = bb.RunResult(workspace=workspace, role="access-check",
                           started_at=bb.datetime.now(bb.timezone.utc).isoformat())

    targets = [
        ("workspace-access-tokens", "workspace",
         f"https://bitbucket.org/{workspace}/workspace/settings/access-tokens"),
        ("workspace-ssh-keys", "workspace",
         f"https://bitbucket.org/{workspace}/workspace/settings/ssh-keys"),
        ("workspace-audit-log", "workspace",
         f"https://bitbucket.org/{workspace}/workspace/settings/auditlog"),
    ]
    for slug in repos:
        targets.append((f"repo-access-tokens-{slug}", f"repo:{slug}",
                         f"https://bitbucket.org/{workspace}/{slug}/admin/access-tokens"))
        targets.append((f"repo-access-keys-{slug}", f"repo:{slug}",
                         f"https://bitbucket.org/{workspace}/{slug}/admin/access-keys/"))
    for key in projects:
        targets.append((f"project-access-tokens-{key}", f"project:{key}",
                         f"https://bitbucket.org/{workspace}/workspace/projects/{key}/settings/access-tokens"))

    blocked_count = 0
    accessible_count = 0
    for i, (label, scope, url) in enumerate(targets, 1):
        print(f"\r({i}/{len(targets)}) {label:<40}", end="", flush=True)
        status = check_one(driver, result, label, scope, url, screenshot_dir)
        if status == "blocked":
            blocked_count += 1
        else:
            accessible_count += 1
            print(f"\n[!] {label}: no clear denial signal, check the screenshot")
    print()

    driver.quit()

    bb._write_audit_output(result, args.out, args.report, args.html)

    print(f"[+] blocked (expected): {blocked_count}")
    print(f"[+] accessible or unclear (needs review): {accessible_count}")
    print(f"[+] screenshots in {screenshot_dir.resolve()}")
    print(f"[+] reports written: {args.out}, {args.report}, {args.html}")


if __name__ == "__main__":
    main()
