"""Mine vulnerable code snippets from GitHub using gosec:
 1. Search for Go repos with security-related keywords
 2. Clone repo, run gosec, extract CWE-labeled snippets
 3. Repeat until target count per class is reached
 4. Save to data/raw/gosec.csv
 
 NOTE:
 This script should be run multiple times to incrementally increase the dataset size.
 It keeps track of visited repos to avoid duplicates.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

GITHUB_TOKEN      = os.getenv("GITHUB_TOKEN", "")
KEEP_CLASSES      = set(os.getenv("KEEP_CLASSES", "").split(",")) - {""}
TARGET_PER_CLASS  = int(os.getenv("CAP", 1000))
OUTPUT_CSV        = Path("data/raw/gosec.csv")
VISITED_FILE      = Path("data/raw/.visited_repos.txt")
WORK_DIR          = Path("data/tmp/mine")

MAX_BRANCHES      = 5
REPO_TIMEOUT_S    = 300
GOSEC_TIMEOUT_S   = 240
CLONE_TIMEOUT_S   = 60
MAX_REPO_SIZE_MB  = 150
MIN_FREE_DISK_MB  = 500

SKIP_PATH_RE = re.compile(r"(_test\.go$|/testdata/|/vendor/)")

# Comment queries if you want to focus on specific CWE classes
SEARCH_QUERIES = [
    "language:go stars:>=0 topic:security",
    "language:go stars:>=0 http server",
    "language:go stars:>=0 web api",
    "language:go stars:>=0 microservice",
    "language:go stars:>=0 grpc server",
    "language:go stars:>=0 rest api",
    "language:go stars:>=0 file upload",
    "language:go stars:>=0 cli tool",
    "language:go stars:>=0 authentication",
    "language:go stars:>=0 database sql query",
    "language:go stars:>=0 postgres mysql",
    "language:go stars:>=0 sqlite orm",
    "language:go stars:>=0 crud admin",
    "language:go stars:>=0 web app database",
    "language:go stars:>=0 database sql",
    "language:go stars:>=0 backend database",
    "language:go stars:>=0 http proxy",
    "language:go stars:>=0 webhook handler",
    "language:go stars:>=0 http client fetch url",
    "language:go stars:>=0 reverse proxy",
    "language:go stars:>=0 url scraper",
    "language:go stars:>=0 api gateway",
]


def github_headers() -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def free_disk_mb() -> float:
    return shutil.disk_usage(tempfile.gettempdir()).free / (1024 * 1024)


def search_repos() -> list[tuple[str, int]]:
    params = {
        "q": random.choice(SEARCH_QUERIES),
        "sort": "updated",
        "per_page": 10,
        "page": random.randint(1, 10),
    }
    try:
        response = requests.get(
            "https://api.github.com/search/repositories",
            headers=github_headers(),
            params=params,
            timeout=15,
        )
        response.raise_for_status()
        return [(r["clone_url"], r.get("size", 0)) for r in response.json().get("items", [])]
    except Exception as exc:
        log.warning("GitHub search failed: %s", exc)
        return []


def list_remote_branches(repo_url: str) -> list[str]:
    try:
        result = subprocess.run(
            ["git", "ls-remote", "--heads", repo_url],
            capture_output=True, text=True, timeout=CLONE_TIMEOUT_S,
        )
        return [
            line.split("\t")[1].removeprefix("refs/heads/")
            for line in result.stdout.splitlines()
        ]
    except Exception:
        return ["HEAD"]


def clone(repo_url: str, branch: str, target: Path) -> bool:
    shutil.rmtree(target, ignore_errors=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth=1", "--no-tags", "--branch", branch, repo_url, str(target)],
            capture_output=True, timeout=CLONE_TIMEOUT_S, check=True,
        )
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def run_gosec(path: Path) -> list[dict]:
    try:
        result = subprocess.run(
            ["gosec", "-fmt=json", "-quiet", "./..."],
            capture_output=True, text=True, cwd=path, timeout=GOSEC_TIMEOUT_S,
        )
        return json.loads(result.stdout).get("Issues") or []
    except subprocess.TimeoutExpired:
        log.warning("gosec timeout in %s", path)
        return []
    except (json.JSONDecodeError, AttributeError):
        return []


def extract_findings(issues: list[dict]) -> list[tuple[str, str]]:
    findings = []
    for issue in issues:
        if SKIP_PATH_RE.search(issue.get("file", "")):
            continue
        cwe = issue.get("cwe")
        if not isinstance(cwe, dict):
            continue
        cwe_id  = f"CWE-{cwe.get('id', '')}"
        snippet = issue.get("code", "").strip()
        if cwe_id in KEEP_CLASSES and snippet:
            findings.append((cwe_id, snippet))
    return findings


def count_existing() -> dict[str, int]:
    counts = {cwe: 0 for cwe in KEEP_CLASSES}
    for csv_path in sorted(OUTPUT_CSV.parent.glob("*.csv")):
        with open(csv_path, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                cwe = row.get("cwe_id", "")
                if cwe in counts:
                    counts[cwe] += 1
    return counts


def save_findings(findings: list[tuple[str, str]]) -> None:
    write_header = not OUTPUT_CSV.exists()
    with open(OUTPUT_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["cwe_id", "snippet"])
        if write_header:
            writer.writeheader()
        for cwe_id, snippet in findings:
            writer.writerow({"cwe_id": cwe_id, "snippet": snippet})


def target_reached(counts: dict[str, int]) -> bool:
    return all(counts[cwe] >= TARGET_PER_CLASS for cwe in KEEP_CLASSES)


def load_visited() -> set[str]:
    if not VISITED_FILE.exists():
        return set()
    return set(VISITED_FILE.read_text().splitlines())


def mark_visited(repo_url: str) -> None:
    with open(VISITED_FILE, "a") as f:
        f.write(repo_url + "\n")


def scan_repo(repo_url: str, counts: dict[str, int]) -> None:
    start  = time.time()
    clone_path = WORK_DIR / "repo"

    branches = list_remote_branches(repo_url)
    random.shuffle(branches)

    for branch in branches[:MAX_BRANCHES]:
        if time.time() - start > REPO_TIMEOUT_S:
            log.info("Repo timeout reached, moving on")
            break
        if free_disk_mb() < MIN_FREE_DISK_MB:
            log.warning("Low disk (%.0f MB free), skipping branch", free_disk_mb())
            break

        log.info("  Branch: %s | disk: %.0f MB", branch, free_disk_mb())

        if not clone(repo_url, branch, clone_path):
            continue

        try:
            if not (clone_path / "go.mod").exists():
                continue
            findings = extract_findings(run_gosec(clone_path))
            if findings:
                save_findings(findings)
                for cwe_id, _ in findings:
                    counts[cwe_id] = counts.get(cwe_id, 0) + 1
                log.info("  %d findings saved", len(findings))
        finally:
            shutil.rmtree(clone_path, ignore_errors=True)


if __name__ == "__main__":
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    counts  = count_existing()
    visited = load_visited()

    log.info("Target: %d per class | Current: %s", TARGET_PER_CLASS, dict(sorted(counts.items())))

    while not target_reached(counts):
        for repo_url, size_kb in search_repos():
            if target_reached(counts):
                break
            if repo_url in visited:
                continue
            if size_kb / 1024 > MAX_REPO_SIZE_MB:
                mark_visited(repo_url)
                continue
            if free_disk_mb() < MIN_FREE_DISK_MB:
                log.warning("Low disk, waiting 30s...")
                time.sleep(30)
                continue

            log.info("Scanning: %s", repo_url)
            mark_visited(repo_url)
            scan_repo(repo_url, counts)

            remaining = {cwe: TARGET_PER_CLASS - counts[cwe] for cwe in KEEP_CLASSES if counts[cwe] < TARGET_PER_CLASS}
            if remaining:
                log.info("Remaining: %s", dict(sorted(remaining.items())))

        time.sleep(1)

    log.info("Done. Final counts: %s", dict(sorted(counts.items())))
