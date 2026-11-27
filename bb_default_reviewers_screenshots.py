#!/usr/bin/env python3
"""
Screenshots every repository's Default reviewers page and records whether
reviewers are actually configured. Confirmed empty state: the explainer
line ("These users will be added as reviewers on new pull requests by
default.") with no listed reviewers, just the "Add reviewers" button.
Feeds results into bitbadger's own report pipeline under the existing
no-default-reviewers check (or default-reviewers-configured for the rare
exception), so it slots into the usual report format.

Usage:
    python3 bb_default_reviewers_screenshots.py --workspace <workspace> \
        --session bb-session.json --bb-token-file bb-token-last-day.txt \
        --out default-reviewers-run.json --report default-reviewers-report.md \
        --html default-reviewers-report.html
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

EMPTY_MARKER = "These users will be added as reviewers on new pull requests by default."


def load_session(driver, session_path):
    driver.get("https://bitbucket.org/")
    cookies = json.load(open(session_path))
    for c in cookies:
        c.pop("sameSite", None)
        try:
            driver.add_cookie(c)
        except Exception:
            pass


def classify(body_text):
    return "empty" if EMPTY_MARKER in body_text else "configured"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--session", default="bb-session.json")
    parser.add_argument("--bb-token-file", default="bb-token-last-day.txt")
    parser.add_argument("--bb-email", default=None)
    parser.add_argument("--screenshot-dir", default="default-reviewers-screenshots")
    parser.add_argument("--out", default="default-reviewers-run.json")
    parser.add_argument("--report", default="default-reviewers-report.md")
    parser.add_argument("--html", default="default-reviewers-report.html")
    args = parser.parse_args()
    workspace = args.workspace

    token = open(args.bb_token_file).read().strip()
    client = bb.BitbucketClient(token, args.bb_email)
    repos, resp = client.get_paginated(f"repositories/{workspace}")
    if resp.status_code != 200:
        print(f"[!] could not list repositories (HTTP {resp.status_code}), aborting")
        return
    slugs = [r["slug"] for r in repos]
    print(f"[+] {len(slugs)} repositories to check")

    screenshot_dir = Path(args.screenshot_dir)
    screenshot_dir.mkdir(exist_ok=True)

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1400,1000")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    load_session(driver, args.session)

    result = bb.RunResult(workspace=workspace, role="default-reviewers-sweep",
                           started_at=bb.datetime.now(bb.timezone.utc).isoformat())

    empty_count = 0
    configured_count = 0
    for i, slug in enumerate(slugs, 1):
        print(f"\r({i}/{len(slugs)}) {slug:<50}", end="", flush=True)
        screenshot_path = screenshot_dir / f"{slug}.png"
        try:
            driver.get(f"https://bitbucket.org/{workspace}/{slug}/admin/pullrequests/reviewers/")
            time.sleep(3)
            driver.save_screenshot(str(screenshot_path))
            body_text = driver.find_element("tag name", "body").text
            status = classify(body_text)
            evidence = json.dumps({"screenshot": str(screenshot_path.resolve())})
            if status == "empty":
                bb.add(result, "no-default-reviewers", f"repo:{slug}",
                       "No default reviewers configured.", evidence)
                empty_count += 1
            else:
                bb.add(result, "default-reviewers-configured", f"repo:{slug}",
                       f"Default reviewers are configured for {slug}.", evidence)
                configured_count += 1
        except Exception as e:
            print(f"\n[!] {slug}: {e}")
    print()

    driver.quit()

    bb._write_audit_output(result, args.out, args.report, args.html)
    print(f"[+] no reviewers configured: {empty_count}")
    print(f"[+] reviewers configured (exception): {configured_count}")
    print(f"[+] screenshots in {screenshot_dir.resolve()}")
    print(f"[+] reports written: {args.out}, {args.report}, {args.html}")


if __name__ == "__main__":
    main()
