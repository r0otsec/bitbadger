#!/usr/bin/env python3
"""
One-time interactive login helper. Opens a real, visible Chromium window so
you can log into bitbucket.org yourself (password, SSO, 2FA, whatever your
account needs), then saves the resulting cookies to a local file so later
scripts can reuse the session without ever seeing your credentials.

Usage:
    python3 bb_login.py --out bb-session.json
"""
import argparse
import json

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

# Selenium Manager (the auto-downloader for browser/driver binaries) doesn't
# run on this machine, so point it straight at the system packages instead.
CHROMEDRIVER_PATH = "/usr/bin/chromedriver"
CHROMIUM_PATH = "/usr/bin/chromium"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="bb-session.json")
    args = parser.parse_args()

    options = Options()
    options.binary_location = CHROMIUM_PATH
    options.add_argument("--start-maximized")
    service = Service(executable_path=CHROMEDRIVER_PATH)
    driver = webdriver.Chrome(service=service, options=options)
    driver.get("https://bitbucket.org/account/signin/")

    input(
        "\nA browser window just opened. Log into Bitbucket there as normal "
        "(password, SSO, 2FA, whatever's needed).\n"
        "Once you're actually in and can see your dashboard, come back here "
        "and press Enter...\n"
    )

    cookies = driver.get_cookies()
    with open(args.out, "w") as f:
        json.dump(cookies, f, indent=2)
    driver.quit()
    print(f"[+] session saved to {args.out} ({len(cookies)} cookies)")


if __name__ == "__main__":
    main()
