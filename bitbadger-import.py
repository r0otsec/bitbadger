#!/usr/bin/env python3
"""
BitBadger checklist importer. Merges bitbadger.py JSON run output into a
Bitbucket Cloud Security Review Checklist workbook, and marks rows that need
Atlassian organization admin access (admin.atlassian.com) as out of scope when
that access wasn't granted.

Nothing here is client-specific. It only reads the checklist's own column
headers (Sub-area / Title / Description / Location / Default Value / Status /
Evidence/Notes / Date / Remediation / Reference) and the auditor's JSON
schema, so it runs against any copy of the checklist template.

Usage:
    python3 bitbadger-import.py \
        --checklist "Bitbucket Cloud Security Review Checklist.xlsx" \
        --out "Bitbucket Cloud Security Review Checklist - filled.xlsx" \
        --run admin-run.json --run standard-run.json \
        --no-org-admin-access

Existing Status/Evidence/Date cells are never overwritten unless --force is given,
so re-running this after manual edits is safe.
"""
import argparse
import json
from datetime import datetime, timezone

VERSION = "0.1.0"

import openpyxl

HEADER_ROW = None  # auto-detected per sheet: the first row containing a "Title" cell

# check_id (from bitbadger.py) -> substring to match against the checklist's
# own "Title" column, case-insensitive
CHECK_ROW_MAP = {
    "repo-visibility": "Confirm repository visibility",
    "project-visibility": "Confirm project visibility",
    "branch-protection-missing": "Restrict push and merge access",
    "branch-push-unrestricted": "Restrict push and merge access",
    "branch-force-push-allowed": "Prevent force-push and branch deletion",
    "branch-delete-allowed": "Prevent force-push and branch deletion",
    "branch-no-required-approvals": "Require a minimum number of pull request approvals",
    "no-default-reviewers": "Require approval from designated default reviewers",
    "pipelines-var-not-secured": "Mark all sensitive Pipelines variables as Secured",
    "snippet-public": "Review the visibility and edit model of workspace Snippets",
}

# Evidence-only: a judgement call, so we fill Evidence/Notes but never assert Status.
INFO_ONLY_MAP = {
    "workspace-permissions": "Minimize the number of Workspace Admins/Owners",
    "deploy-keys-present": "Prefer the narrowest-scope access key",
}

# these already have their own named rows in the checklist via the
# --no-org-admin-access out-of-scope marking, so don't dump them again
# into the supplementary sheet
MANUAL_CHECKS = {
    "manual-ip-allowlist", "manual-oauth-consumers", "manual-marketplace-apps",
    "manual-access-tokens", "manual-app-passwords", "manual-audit-log",
    "org-sso-2fa", "org-saml-idp",
}

MAPPED_CHECKS = set(CHECK_ROW_MAP) | set(INFO_ONLY_MAP) | MANUAL_CHECKS

SUPPLEMENTARY_SHEET = "Supplementary (Automated)"
SUPPLEMENTARY_HEADERS = ["Scope", "Check", "Severity", "Summary", "Evidence", "Date"]

MAX_EVIDENCE_ITEMS = 15

OOS_NOTE = ("Out of scope for this engagement, no Atlassian organization admin "
            "access (admin.atlassian.com). Bitbucket workspace-level access only.")
OOS_MIXED_NOTE = ("NOTE: the admin.atlassian.com portion of this check is out of "
                   "scope for this engagement (no organization admin access granted). "
                   "Workspace-level (bitbucket.org) portion only, if applicable.")


def load_findings(run_paths):
    findings = []
    repo_scopes = set()
    for path in run_paths:
        with open(path) as f:
            data = json.load(f)
        findings.extend(data["findings"])
        repo_scopes.update(s for s in data.get("raw", {}) if s.startswith("repo:"))
    return findings, repo_scopes


def header_map(ws, scan_rows=10):
    """Look for a cell literally containing 'Title' rather than assuming a fixed
    row number: these sheets have a title row and a spacer row above the header."""
    for row in range(1, min(scan_rows, ws.max_row) + 1):
        values = [c.value for c in ws[row]]
        if any(v and str(v).strip() == "Title" for v in values):
            headers = {}
            for cell in ws[row]:
                if cell.value:
                    headers[str(cell.value).strip()] = cell.column
            return row, headers
    return None, {}


def find_row(ws, header_row, headers, title_substring):
    title_col = headers.get("Title")
    if not title_col:
        return None
    for row in range(header_row + 1, ws.max_row + 1):
        val = ws.cell(row=row, column=title_col).value
        if val and title_substring.lower() in str(val).lower():
            return row
    return None


def set_cell(ws, row, headers, col_name, value, force):
    col = headers.get(col_name)
    if not col:
        return
    cell = ws.cell(row=row, column=col)
    if cell.value and not force:
        return
    cell.value = value


def import_findings(wb, findings, repo_scopes, force, run_date):
    by_check = {}
    for f in findings:
        by_check.setdefault(f["check"], []).append(f)

    for sheet in wb.worksheets:
        header_row, headers = header_map(sheet)
        if header_row is None:
            continue

        for check_id, title_sub in CHECK_ROW_MAP.items():
            row = find_row(sheet, header_row, headers, title_sub)
            if not row:
                continue
            hits = by_check.get(check_id, [])
            if hits:
                evidence = "; ".join(f"{h['scope']}: {h['summary']}" for h in hits[:MAX_EVIDENCE_ITEMS])
                if len(hits) > MAX_EVIDENCE_ITEMS:
                    evidence += f"; ...and {len(hits) - MAX_EVIDENCE_ITEMS} more"
                set_cell(sheet, row, headers, "Status", "Fail", force)
                set_cell(sheet, row, headers, "Evidence/Notes", f"[Automated] {evidence}", force)
            else:
                set_cell(sheet, row, headers, "Status", "Pass", force)
                set_cell(sheet, row, headers, "Evidence/Notes",
                         f"[Automated] Checked {len(repo_scopes)} repositories, no issues found.", force)
            set_cell(sheet, row, headers, "Date", run_date, force)

        for check_id, title_sub in INFO_ONLY_MAP.items():
            row = find_row(sheet, header_row, headers, title_sub)
            if not row:
                continue
            hits = by_check.get(check_id, [])
            if not hits:
                continue
            evidence = "; ".join(f"{h['scope']}: {h['summary']}" for h in hits[:MAX_EVIDENCE_ITEMS])
            set_cell(sheet, row, headers, "Evidence/Notes", f"[Automated, review] {evidence}", force)
            set_cell(sheet, row, headers, "Date", run_date, force)

    leftover = [f for f in findings if f["check"] not in MAPPED_CHECKS]
    if leftover:
        write_supplementary(wb, leftover, run_date)


def write_supplementary(wb, leftover, run_date):
    if SUPPLEMENTARY_SHEET in wb.sheetnames:
        ws = wb[SUPPLEMENTARY_SHEET]
    else:
        ws = wb.create_sheet(SUPPLEMENTARY_SHEET)
        ws.append(SUPPLEMENTARY_HEADERS)
    for f in leftover:
        ws.append([f["scope"], f["check"], f["severity"], f["summary"], f.get("evidence", ""), run_date])


def mark_out_of_scope(wb, force, run_date):
    for sheet in wb.worksheets:
        header_row, headers = header_map(sheet)
        if header_row is None or "Location" not in headers:
            continue
        loc_col = headers["Location"]
        for row in range(header_row + 1, sheet.max_row + 1):
            loc = sheet.cell(row=row, column=loc_col).value
            if not loc or "admin.atlassian.com" not in str(loc):
                continue
            mixed = "bitbucket.org" in str(loc)
            if mixed:
                notes_col = headers.get("Evidence/Notes")
                if notes_col:
                    cell = sheet.cell(row=row, column=notes_col)
                    existing = str(cell.value) if cell.value else ""
                    if OOS_MIXED_NOTE not in existing:
                        cell.value = f"{existing} | {OOS_MIXED_NOTE}".strip(" |") if existing else OOS_MIXED_NOTE
            else:
                set_cell(sheet, row, headers, "Status", "Out of Scope", force)
                set_cell(sheet, row, headers, "Evidence/Notes", OOS_NOTE, force)
            set_cell(sheet, row, headers, "Date", run_date, force)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"BitBadger checklist importer {VERSION}")
    parser.add_argument("--checklist", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--run", action="append", default=[],
                         help="bitbadger.py JSON output file, repeatable")
    parser.add_argument("--no-org-admin-access", action="store_true",
                         help="Mark every row that depends on admin.atlassian.com as out of scope")
    parser.add_argument("--force", action="store_true",
                         help="Overwrite cells that already have a value")
    args = parser.parse_args()

    wb = openpyxl.load_workbook(args.checklist)
    run_date = datetime.now(timezone.utc).date().isoformat()

    if args.run:
        findings, repo_scopes = load_findings(args.run)
        import_findings(wb, findings, repo_scopes, args.force, run_date)

    if args.no_org_admin_access:
        mark_out_of_scope(wb, args.force, run_date)

    wb.save(args.out)
    print(f"[+] wrote {args.out}")


if __name__ == "__main__":
    main()
