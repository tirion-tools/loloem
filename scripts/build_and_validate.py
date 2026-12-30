#!/usr/bin/env python3
"""
Validate all LOLOEM entries under `entries/` and compile deterministic feeds:
  - `api/v1/loloem.json`
  - `api/v1/loloem.csv`

Zero third-party dependencies (pure Python 3 stdlib).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRIES_DIR = ROOT / "entries"
API_DIR = ROOT / "api" / "v1"
JSON_OUT = API_DIR / "loloem.json"
CSV_OUT = API_DIR / "loloem.csv"

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{3,80}$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
CWE_RE = re.compile(r"^CWE-[0-9]{1,5}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

VALID_CATEGORIES = {
    "co_installer",
    "oem_updater",
    "peripheral_installer",
    "hardware_utility",
    "support_agent",
}
VALID_OS = {"windows", "macos", "linux"}
VALID_SEVERITIES = {"medium", "high", "critical"}
VALID_DETECTION_MODES = {"eol_file_presence", "version_or_hash"}

REQUIRED_FIELDS = {
    "id",
    "vendor",
    "product",
    "component",
    "category",
    "os",
    "cves",
    "cwes",
    "severity",
    "eol",
    "detection_mode",
    "file_globs",
    "default_paths",
    "service_names",
    "vulnerable_sha256",
    "summary",
    "remediation",
    "references",
    "added_date",
    "updated_date",
}

OPTIONAL_FIELDS = {
    "cvss_score",
    "affected_versions",
    "fixed_version",
    "remediation_url",
}


def validate_entry(path: Path, data: object) -> list[str]:
    errs: list[str] = []
    if not isinstance(data, dict):
        return [f"{path}: root must be a JSON object"]

    missing = REQUIRED_FIELDS - set(data.keys())
    if missing:
        errs.append(f"{path}: missing required fields: {sorted(missing)}")
    unknown = set(data.keys()) - (REQUIRED_FIELDS | OPTIONAL_FIELDS)
    if unknown:
        errs.append(f"{path}: unknown fields: {sorted(unknown)}")
    if errs:
        return errs

    entry_id = data["id"]
    if not isinstance(entry_id, str) or not ID_RE.match(entry_id):
        errs.append(f"{path}: invalid id {entry_id!r}")
    elif path.stem != entry_id:
        errs.append(f"{path}: filename stem {path.stem!r} must match id {entry_id!r}")

    for field in ("vendor", "product", "component", "summary", "remediation"):
        val = data[field]
        if not isinstance(val, str) or len(val.strip()) < 2:
            errs.append(f"{path}: {field} must be a non-empty string")
        elif "\u2014" in val:
            errs.append(f"{path}: avoid em-dash characters in {field}")

    if data["category"] not in VALID_CATEGORIES:
        errs.append(f"{path}: invalid category {data['category']!r}")
    if data["severity"] not in VALID_SEVERITIES:
        errs.append(f"{path}: invalid severity {data['severity']!r}")
    if not isinstance(data["eol"], bool):
        errs.append(f"{path}: eol must be boolean")
    if data["detection_mode"] not in VALID_DETECTION_MODES:
        errs.append(f"{path}: invalid detection_mode {data['detection_mode']!r}")
    if data["detection_mode"] == "eol_file_presence" and not data["eol"]:
        errs.append(
            f"{path}: detection_mode 'eol_file_presence' requires eol=true to prevent false positives"
        )

    os_list = data["os"]
    if not isinstance(os_list, list) or not os_list or any(o not in VALID_OS for o in os_list):
        errs.append(f"{path}: os must be a non-empty list of {sorted(VALID_OS)}")

    cves = data["cves"]
    if not isinstance(cves, list) or not cves or any(not isinstance(c, str) or not CVE_RE.match(c) for c in cves):
        errs.append(f"{path}: cves must be a non-empty list of valid CVE IDs")

    cwes = data["cwes"]
    if not isinstance(cwes, list) or any(not isinstance(c, str) or not CWE_RE.match(c) for c in cwes):
        errs.append(f"{path}: cwes must be a list of valid CWE IDs")

    cvss = data.get("cvss_score")
    if cvss is not None:
        if not isinstance(cvss, (int, float)) or isinstance(cvss, bool) or not (0.0 <= float(cvss) <= 10.0):
            errs.append(f"{path}: cvss_score must be null or between 0.0 and 10.0")

    globs = data["file_globs"]
    if not isinstance(globs, list) or not globs or any(not isinstance(g, str) or len(g.strip()) < 3 for g in globs):
        errs.append(f"{path}: file_globs must be a non-empty list of filename patterns")

    for list_field in ("default_paths", "service_names"):
        val = data[list_field]
        if not isinstance(val, list) or any(not isinstance(x, str) or not x.strip() for x in val):
            errs.append(f"{path}: {list_field} must be a list of non-empty strings")

    hashes = data["vulnerable_sha256"]
    if not isinstance(hashes, list) or any(not isinstance(h, str) or not SHA256_RE.match(h) for h in hashes):
        errs.append(f"{path}: vulnerable_sha256 must contain lowercase 64-char hex SHA-256 digests")

    refs = data["references"]
    if not isinstance(refs, list) or not refs or any(not isinstance(r, str) or not r.startswith("https://") for r in refs):
        errs.append(f"{path}: references must be a non-empty list of https:// URLs")

    rem_url = data.get("remediation_url")
    if rem_url is not None and (not isinstance(rem_url, str) or not rem_url.startswith("https://")):
        errs.append(f"{path}: remediation_url must be null or an https:// URL")

    for date_field in ("added_date", "updated_date"):
        val = data[date_field]
        if not isinstance(val, str) or not DATE_RE.match(val):
            errs.append(f"{path}: {date_field} must be YYYY-MM-DD")

    return errs


def compile_json(entries: list[dict]) -> str:
    payload = {
        "schema_version": 1,
        "catalog": "loloem",
        "license": "Apache-2.0",
        "repository": "https://github.com/tirion-tools/loloem",
        "entry_count": len(entries),
        "entries": entries,
    }
    return json.dumps(payload, indent=2, sort_keys=False) + "\n"


def compile_csv(entries: list[dict]) -> str:
    buf = io.StringIO()
    cols = [
        "id",
        "vendor",
        "product",
        "component",
        "category",
        "os",
        "cves",
        "cwes",
        "cvss_score",
        "severity",
        "eol",
        "detection_mode",
        "affected_versions",
        "fixed_version",
        "file_globs",
        "default_paths",
        "service_names",
        "vulnerable_sha256",
        "remediation_url",
        "references",
        "updated_date",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    writer.writeheader()
    for e in entries:
        writer.writerow(
            {
                "id": e["id"],
                "vendor": e["vendor"],
                "product": e["product"],
                "component": e["component"],
                "category": e["category"],
                "os": ";".join(e["os"]),
                "cves": ";".join(e["cves"]),
                "cwes": ";".join(e["cwes"]),
                "cvss_score": "" if e.get("cvss_score") is None else e["cvss_score"],
                "severity": e["severity"],
                "eol": "true" if e["eol"] else "false",
                "detection_mode": e["detection_mode"],
                "affected_versions": e.get("affected_versions") or "",
                "fixed_version": e.get("fixed_version") or "",
                "file_globs": ";".join(e["file_globs"]),
                "default_paths": ";".join(e["default_paths"]),
                "service_names": ";".join(e["service_names"]),
                "vulnerable_sha256": ";".join(e["vulnerable_sha256"]),
                "remediation_url": e.get("remediation_url") or "",
                "references": ";".join(e["references"]),
                "updated_date": e["updated_date"],
            }
        )
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate LOLOEM entries and build API feeds")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if api/v1/loloem.{json,csv} are out of date instead of writing them",
    )
    args = parser.parse_args()

    entry_paths = sorted(ENTRIES_DIR.rglob("*.json"))
    if not entry_paths:
        print("ERROR: no entry JSON files found under entries/", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    entries: list[dict] = []
    seen_ids: set[str] = set()

    for p in entry_paths:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            all_errors.append(f"{p}: invalid JSON: {exc}")
            continue
        errs = validate_entry(p.relative_to(ROOT), data)
        if errs:
            all_errors.extend(errs)
            continue
        eid = data["id"]
        if eid in seen_ids:
            all_errors.append(f"{p}: duplicate entry id {eid!r}")
            continue
        seen_ids.add(eid)
        entries.append(data)

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    entries.sort(key=lambda e: e["id"])
    json_text = compile_json(entries)
    csv_text = compile_csv(entries)

    if args.check:
        stale = []
        if not JSON_OUT.exists() or JSON_OUT.read_text(encoding="utf-8") != json_text:
            stale.append(str(JSON_OUT.relative_to(ROOT)))
        if not CSV_OUT.exists() or CSV_OUT.read_text(encoding="utf-8") != csv_text:
            stale.append(str(CSV_OUT.relative_to(ROOT)))
        if stale:
            print(
                f"ERROR: compiled feed(s) out of date: {', '.join(stale)}. Run `python3 scripts/build_and_validate.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: validated {len(entries)} LOLOEM entries and verified compiled feeds.")
        return 0

    API_DIR.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json_text, encoding="utf-8")
    CSV_OUT.write_text(csv_text, encoding="utf-8")
    print(f"OK: validated {len(entries)} LOLOEM entries and wrote {JSON_OUT.relative_to(ROOT)} + {CSV_OUT.relative_to(ROOT)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
