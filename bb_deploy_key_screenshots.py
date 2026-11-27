#!/usr/bin/env python3
"""
Screenshots the Access keys page for every repository flagged by the
deploy-keys-present check in an existing bitbadger run, since this is
visual evidence a report can cite directly rather than just the API's
label/count summary.

Usage:
    python3 bb_deploy_key_screenshots.py --workspace <workspace> \
        --source-run admin-run.json --session bb-session.json \
        --out deploy-key-screenshots
"""
import argparse
import json
import time
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

CHROMEDRIVER_PATH = "/usr/bin/chromedriver"
CHROMIUM_PATH = "/usr/bin/chromium"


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
    parser.add_argument("--source-run", help="An existing bitbadger run JSON to pull affected repos from")
    parser.add_argument("--repos", default="", help="Comma-separated repo slugs, instead of --source-run")
    parser.add_argument("--session", default="bb-session.json")
    parser.add_argument("--out", default="deploy-key-screenshots")
    args = parser.parse_args()

    if args.repos:
        repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    elif args.source_run:
        source = json.load(open(args.source_run))
        repos = sorted({f["scope"].split(":", 1)[1] for f in source["findings"]
                         if f["check"] == "deploy-keys-present" and f["scope"].startswith("repo:")})
    else:
        parser.error("pass either --repos or --source-run")

    print(f"[+] {len(repos)} repositories to screenshot")

    out_dir = Path(args.out)
    out_dir.mkdir(exist_ok=True)

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1400,1000")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    load_session(driver, args.session)

    for i, repo in enumerate(repos, 1):
        print(f"\r({i}/{len(repos)}) {repo:<55}", end="", flush=True)
        driver.get(f"https://bitbucket.org/{args.workspace}/{repo}/admin/access-keys/")
        time.sleep(3)
        driver.save_screenshot(str(out_dir / f"{repo}.png"))
    print()

    driver.quit()
    print(f"[+] {len(repos)} screenshots saved to {out_dir.resolve()}")


if __name__ == "__main__":
    main()
