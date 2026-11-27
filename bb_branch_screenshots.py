#!/usr/bin/env python3
"""
Screenshots each affected repository's Branch restrictions page, since it's
one page showing push restriction, force-push, delete protection and
required-approvals state all together. Reads which repos are actually
affected by each check straight from an existing bitbadger run (so it only
visits repos that are actually flagged, not all 90), and writes new findings
carrying the screenshot as evidence under the same check IDs already used
by the main tool, so they slot into the same report pipeline.

Usage:
    python3 bb_branch_screenshots.py --workspace <workspace> \
        --source-run combined-run5.json --session bb-session.json \
        --out branch-evidence-run.json --report branch-evidence-report.md \
        --html branch-evidence-report.html
"""
import argparse
import json
import time
from collections import defaultdict
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

import bitbadger as bb

CHROMEDRIVER_PATH = "/usr/bin/chromedriver"
CHROMIUM_PATH = "/usr/bin/chromium"

BRANCH_CHECKS = (
    "branch-push-unrestricted",
    "branch-force-push-allowed",
    "branch-no-required-approvals",
    "branch-delete-allowed",
)


def load_session(driver, session_path):
    driver.get("https://bitbucket.org/")
    cookies = json.load(open(session_path))
    for c in cookies:
        c.pop("sameSite", None)
        try:
            driver.add_cookie(c)
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--source-run", required=True, help="Existing bitbadger run JSON to read affected repos from")
    parser.add_argument("--session", default="bb-session.json")
    parser.add_argument("--screenshot-dir", default="branch-restriction-screenshots")
    parser.add_argument("--out", default="branch-evidence-run.json")
    parser.add_argument("--report", default="branch-evidence-report.md")
    parser.add_argument("--html", default="branch-evidence-report.html")
    args = parser.parse_args()
    workspace = args.workspace

    source = json.load(open(args.source_run))
    repo_checks = defaultdict(set)  # repo slug -> set of checks it's flagged for
    for f in source["findings"]:
        if f["check"] in BRANCH_CHECKS and f["scope"].startswith("repo:"):
            repo_checks[f["scope"].split(":", 1)[1]].add(f["check"])

    print(f"[+] {len(repo_checks)} repositories affected by at least one branch-protection check")

    screenshot_dir = Path(args.screenshot_dir)
    screenshot_dir.mkdir(exist_ok=True)

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1400,1000")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    load_session(driver, args.session)

    result = bb.RunResult(workspace=workspace, role="branch-evidence",
                           started_at=bb.datetime.now(bb.timezone.utc).isoformat())

    for i, (slug, checks) in enumerate(sorted(repo_checks.items()), 1):
        print(f"\r({i}/{len(repo_checks)}) {slug:<50}", end="", flush=True)
        screenshot_path = screenshot_dir / f"{slug}.png"
        try:
            driver.get(f"https://bitbucket.org/{workspace}/{slug}/admin/branch-restrictions")
            time.sleep(3)
            driver.save_screenshot(str(screenshot_path))
            evidence = json.dumps({"screenshot": str(screenshot_path.resolve())})
            # re-add the same findings the source run already has for this repo,
            # now carrying the screenshot, so they slot into the usual report
            # under the existing check titles/severities/remediation
            for check in checks:
                orig = next(f for f in source["findings"]
                            if f["check"] == check and f["scope"] == f"repo:{slug}")
                bb.add(result, check, f"repo:{slug}", orig["summary"], evidence, severity=orig["severity"])
        except Exception as e:
            print(f"\n[!] {slug}: {e}")
    print()

    driver.quit()

    bb._write_audit_output(result, args.out, args.report, args.html)
    print(f"[+] screenshots in {screenshot_dir.resolve()}")
    print(f"[+] reports written: {args.out}, {args.report}, {args.html}")


if __name__ == "__main__":
    main()
