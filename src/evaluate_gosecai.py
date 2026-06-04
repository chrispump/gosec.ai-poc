"""Compare gosec vs. gosec.ai

For each test repo:
  1. Run gosec (snippet and CWE)
  2. Run gosec.ai (predicted CWE and confidence)
  3. Compare and record agreement / disagreement

Output:
  data/evaluation/results.csv (per-snippet comparison)

Usage:
  python src/evaluate_gosecai.py --repos 20
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import random
import re
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

import requests
import torch
from dotenv import load_dotenv
from peft import PeftModel
from sklearn.metrics import classification_report
from transformers import AutoModelForSequenceClassification, AutoTokenizer

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

GITHUB_TOKEN     = os.getenv("GITHUB_TOKEN", "")
ADAPTER_PATH     = Path("cwe-codebert-lora")
LABEL_MAP_PATH   = Path("data/processed/label_map.json")
VISITED_FILE     = Path("data/raw/.visited_repos.txt")
OUTPUT_DIR       = Path("data/evaluation")
WORK_DIR         = Path("data/tmp/eval")
BASE_MODEL       = "microsoft/codebert-base"
MAX_LENGTH       = 256
CLONE_TIMEOUT_S  = 60
GOSEC_TIMEOUT_S  = 180
MAX_REPO_SIZE_MB = 100
SKIP_PATH_RE     = re.compile(r"(_test\.go$|/testdata/|/vendor/)")

SEARCH_QUERIES = [
    "language:go stars:>20",
    "language:go stars:>10 web",
    "language:go stars:>5 api",
    "language:go stars:>10 server",
]


def load_model(label_map: dict) -> tuple:
    id2label = {int(k): v for k, v in label_map["id2label"].items()}
    label2id = label_map["label2id"]

    tokenizer = AutoTokenizer.from_pretrained(ADAPTER_PATH)
    base = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL,
        num_labels=len(id2label),
        id2label=id2label,
        label2id=label2id,
    )
    model = PeftModel.from_pretrained(base, ADAPTER_PATH)
    model.eval()
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    log.info("Model loaded on %s", device)
    return model, tokenizer, device


def predict(snippet: str, model, tokenizer, device: str) -> tuple[str, float]:
    inputs = tokenizer(
        snippet,
        return_tensors="pt",
        truncation=True,
        max_length=MAX_LENGTH,
        padding="max_length",
    ).to(device)
    with torch.no_grad():
        logits = model(**inputs).logits
    probs = torch.softmax(logits, dim=-1)[0]
    best = probs.argmax().item()
    return model.config.id2label[best], round(probs[best].item(), 4)


def search_test_repos(n: int, visited: set[str]) -> list[tuple[str, int]]:
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    candidates = []
    for query in SEARCH_QUERIES:
        params = {"q": query, "sort": "stars", "per_page": 30, "page": random.randint(1, 5)}
        try:
            resp = requests.get(
                "https://api.github.com/search/repositories",
                headers=headers, params=params, timeout=15,
            )
            resp.raise_for_status()
            for item in resp.json().get("items", []):
                url = item["clone_url"]
                size_mb = item.get("size", 0) / 1024  # GitHub returns KB
                if url not in visited and size_mb <= MAX_REPO_SIZE_MB:
                    candidates.append((url, size_mb))
        except Exception as exc:
            log.warning("Search failed: %s", exc)

    random.shuffle(candidates)
    return candidates[:n]


def clone_repo(repo_url: str, target: Path) -> bool:
    shutil.rmtree(target, ignore_errors=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth=1", "--no-tags", repo_url, str(target)],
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
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return []


def extract_findings(issues: list[dict]) -> list[dict]:
    findings = []
    for issue in issues:
        if SKIP_PATH_RE.search(issue.get("file", "")):
            continue
        cwe = issue.get("cwe")
        if not isinstance(cwe, dict):
            continue
        snippet = issue.get("code", "").strip()
        if snippet:
            findings.append({
                "file":      issue.get("file", ""),
                "line":      issue.get("line", ""),
                "gosec_cwe": f"CWE-{cwe.get('id', '')}",
                "snippet":   snippet,
            })
    return findings


def evaluate_repo(repo_url: str, model, tokenizer, device: str) -> list[dict]:
    clone_path = WORK_DIR / "repo"

    if not clone_repo(repo_url, clone_path):
        return []

    try:
        if not (clone_path / "go.mod").exists():
            return []

        findings = extract_findings(run_gosec(clone_path))
        log.info("  gosec: %d findings", len(findings))

        results = []
        for finding in findings:
            predicted_cwe, confidence = predict(finding["snippet"], model, tokenizer, device)
            results.append({
                "repo":         repo_url,
                "file":         finding["file"],
                "line":         finding["line"],
                "gosec_cwe":    finding["gosec_cwe"],
                "gosecai_cwe":  predicted_cwe,
                "gosecai_conf": confidence,
                "agreement":    finding["gosec_cwe"] == predicted_cwe,
            })
        return results
    finally:
        shutil.rmtree(clone_path, ignore_errors=True)


def print_metrics(all_results: list[dict], label_map: dict) -> None:
    known_classes = set(label_map["label2id"].keys())
    filtered = [r for r in all_results if r["gosec_cwe"] in known_classes]

    if not filtered:
        log.warning("No results for known CWE classes.")
        return

    gosec_labels  = [r["gosec_cwe"]   for r in filtered]
    model_labels  = [r["gosecai_cwe"] for r in filtered]
    total         = len(filtered)
    matches       = sum(r["agreement"] for r in filtered)

    print(f"\nTotal findings : {total}")
    print(f"Label matches  : {matches}/{total} ({matches/total*100:.1f}%)")
    print()
    print(classification_report(
        gosec_labels, model_labels,
        labels=sorted(known_classes),
        zero_division=0,
        digits=3,
    ))

    disagreements = [r for r in filtered if not r["agreement"]]
    if disagreements:
        print("Top disagreements:")
        for (gosec, model), count in Counter(
            (r["gosec_cwe"], r["gosecai_cwe"]) for r in disagreements
        ).most_common(10):
            print(f"  gosec={gosec}  model={model}  ({count}x)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", type=int, default=10, help="Number of test repos to evaluate")
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    label_map = json.loads(LABEL_MAP_PATH.read_text())
    model, tokenizer, device = load_model(label_map)

    visited = set(VISITED_FILE.read_text().splitlines()) if VISITED_FILE.exists() else set()
    test_repos = search_test_repos(args.repos, visited)
    log.info("Evaluating %d repos", len(test_repos))

    all_results: list[dict] = []
    for repo_url, size_mb in test_repos:
        log.info("Repo: %s (%.0f MB)", repo_url, size_mb)
        all_results.extend(evaluate_repo(repo_url, model, tokenizer, device))
        log.info("  %d results so far", len(all_results))
        time.sleep(1)

    results_path = OUTPUT_DIR / "results.csv"
    with open(results_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["repo", "file", "line", "gosec_cwe", "gosecai_cwe", "gosecai_conf", "agreement"])
        writer.writeheader()
        writer.writerows(all_results)
    log.info("Results saved to %s", results_path)

    print_metrics(all_results, label_map)
