"""Collect (cwe_id, snippet) pairs from golang/vulndb and NVD API:
1. Fetch vulndb entries from vuln.go.dev HTTP API
2. Enrich with missing CWE IDs from NVD bulk API
3. Fetch GitHub commit diffs and extract vulnerable Go function snippet
4. Write CSV output
"""

from __future__ import annotations

import csv
import logging
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

NVD_API_KEY = os.environ.get("NVD_API_KEY")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")

OUTPUT_PATH = Path("data/raw/go_vulndb.csv")

VULNDB_INDEX = "https://vuln.go.dev/index/vulns.json"
VULNDB_ENTRY = "https://vuln.go.dev/ID/{id}.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_API_URL = "https://api.github.com"
NVD_DELAY = 1.0 if NVD_API_KEY else 6.5
GITHUB_DELAY = 1.0

GO_FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(") # match go function definitions
SKIP_PATH_RE = re.compile(r"(_test\.go$|/testdata/|/vendor/|\.pb\.go$|_generated\.go$|zz_generated)")


@dataclass
class Entry:
    cve_id: str
    cwe_id: str
    repo: str
    commit: str
    symbols: set[str]
    snippet: str = ""


def fetch_vulndb() -> list[Entry]:
    resp = requests.get(VULNDB_INDEX, timeout=30)
    resp.raise_for_status()
    vuln_ids = [item["id"] for item in resp.json()]
    log.info("Fetching %d vulndb entries from vuln.go.dev", len(vuln_ids))

    entries: list[Entry] = []
    for i, vuln_id in enumerate(vuln_ids):
        if i and i % 200 == 0:
            log.info("vulndb progress: %d/%d", i, len(vuln_ids))
        try:
            r = requests.get(VULNDB_ENTRY.format(id=vuln_id), timeout=15)
            r.raise_for_status()
            osv = r.json()
        except requests.RequestException as e:
            log.warning("Failed to fetch %s: %s", vuln_id, e)
            continue

        aliases = osv.get("aliases") or []
        cve_ids = [a for a in aliases if a.startswith("CVE-")]
        cve_id = cve_ids[0] if cve_ids else ""
        repo, commit = _extract_repo_and_commit(osv)
        symbols = _extract_symbols(osv)

        if not cve_id and not commit:
            continue

        entries.append(Entry(cve_id=cve_id, cwe_id="", repo=repo, commit=commit, symbols=symbols))

    log.info("Parsed %d vulndb entries", len(entries))
    return entries


def _extract_repo_and_commit(osv: dict) -> tuple[str, str]:
    for ref in (osv.get("references") or []):
        if ref.get("type") != "FIX":
            continue
        url = ref.get("url", "")
        m = re.match(r"https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]+)", url)
        if m:
            return m.group(1), m.group(2)
    return "", ""


def _extract_symbols(osv: dict) -> set[str]:
    symbols: set[str] = set()
    for affected in (osv.get("affected") or []):
        for imp in (affected.get("ecosystem_specific") or {}).get("imports") or []:
            symbols.update(imp.get("symbols") or [])
    return symbols


def enrich_cwe(entries: list[Entry]) -> None:
    mapping = _fetch_nvd_cwe_mapping()
    missing = [e for e in entries if not e.cwe_id and e.cve_id]
    for entry in missing:
        entry.cwe_id = mapping.get(entry.cve_id, "")
    log.info("CWE enriched: %d/%d", sum(1 for e in missing if e.cwe_id), len(missing))


def _fetch_nvd_cwe_mapping() -> dict[str, str]:
    log.info("Fetching NVD CWE mapping…")
    mapping: dict[str, str] = {}
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    start = 0
    page_size = 2000
    total = None

    while True:
        try:
            resp = requests.get(
                NVD_API_URL,
                params={"startIndex": start, "resultsPerPage": page_size},
                headers=headers,
                timeout=120,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            log.warning("NVD request failed at index %d: %s", start, exc)
            break

        if total is None:
            total = data.get("totalResults", 0)
            log.info("NVD total CVEs: %d", total)

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            cwe_id = _parse_nvd_cwe(cve)
            if cve_id and cwe_id:
                mapping[cve_id] = cwe_id

        start += page_size
        log.info("NVD progress: %d/%s", start, total or "?")
        if total and start >= total:
            break
        time.sleep(NVD_DELAY)

    return mapping


def _parse_nvd_cwe(cve: dict) -> str:
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-") and val not in ("CWE-noinfo", "CWE-Other"):
                return val
    return ""


def fetch_snippets(entries: list[Entry]) -> None:
    candidates = [e for e in entries if e.commit and e.repo]
    log.info("Fetching diffs for %d entries", len(candidates))

    headers = {"Accept": "application/vnd.github.v3+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"

    for i, entry in enumerate(candidates):
        if i and i % 100 == 0:
            log.info("  GitHub progress: %d / %d", i, len(candidates))
        try:
            url = f"{GITHUB_API_URL}/repos/{entry.repo}/commits/{entry.commit}"
            resp = requests.get(url, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()

            go_files = [
                f for f in data.get("files", [])
                if f.get("filename", "").endswith(".go")
                and not SKIP_PATH_RE.search(f.get("filename", ""))
                and f.get("status") in ("modified", "added", "removed")
            ]
            if go_files:
                entry.snippet = _extract_snippet(go_files, entry.symbols)

        except requests.RequestException as exc:
            log.warning("GitHub failed for %s/%s: %s", entry.repo, entry.commit, exc)

        time.sleep(GITHUB_DELAY)


def _extract_snippet(go_files: list[dict], symbols: set[str]) -> str:
    removed_lines: list[str] = []
    for f in go_files:
        for line in (f.get("patch") or "").split("\n"):
            if line.startswith("-") and not line.startswith("---"):
                removed_lines.append(line[1:])

    source = "\n".join(removed_lines)

    if symbols:
        func_body = _find_func(source, symbols)
        if func_body:
            return func_body

    return source[:5000] + ("\n// ... truncated" if len(source) > 5000 else "")


def _find_func(source: str, names: set[str]) -> str:
    lines = source.split("\n")
    for i, line in enumerate(lines):
        m = GO_FUNC_RE.match(line.strip())
        if m and m.group(1) in names:
            body = [line]
            depth = line.count("{") - line.count("}")
            for j in range(i + 1, len(lines)):
                body.append(lines[j])
                depth += lines[j].count("{") - lines[j].count("}")
                if depth <= 0:
                    break
            return "\n".join(body)
    return ""

def write_csv(entries: list[Entry], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["cwe_id", "snippet"])
        writer.writeheader()
        for e in entries:
            if e.cwe_id and e.snippet:
                writer.writerow({"cwe_id": e.cwe_id, "snippet": e.snippet})
    kept = sum(1 for e in entries if e.cwe_id and e.snippet)
    log.info("Wrote %d entries to %s", kept, output)

if __name__ == "__main__":
    entries = fetch_vulndb()
    enrich_cwe(entries)
    fetch_snippets(entries)
    write_csv(entries, OUTPUT_PATH)
