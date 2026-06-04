"""gosec.ai – CWE inference on a Go source file.

Scans a Go file using a sliding window and classifies each snippet
with the fine-tuned CodeBERT LoRA model.

Usage:
    python src/inference.py path/to/file.go
    python src/inference.py path/to/file.go --threshold 0.9
    python src/inference.py path/to/file.go --window 7
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer
from peft import PeftModel

ADAPTER_PATH   = Path("cwe-codebert-lora")
MERGED_PATH    = Path("cwe-codebert-merged")
LABEL_MAP_PATH = Path("data/processed/label_map.json")
BASE_MODEL     = "microsoft/codebert-base"
MAX_LENGTH     = 256

_BLOCK_CMT_RE  = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_CMT_RE   = re.compile(r"//[^\n]*")
_STATEMENT_RE  = re.compile(r":=|[^=!<>]=[^=]|return\b|if\b|for\b|go\b|defer\b|\w+\(")


def load_model():
    device = "cuda" if torch.cuda.is_available() else "cpu"

    if MERGED_PATH.exists():
        tokenizer = AutoTokenizer.from_pretrained(MERGED_PATH, local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(
            MERGED_PATH, local_files_only=True
        )
        model.eval()
        model.to(device)
        return model, tokenizer, device

    print("First run: merging LoRA adapter into base model and saving locally ...")
    label_map = json.loads(LABEL_MAP_PATH.read_text())
    id2label  = {int(k): v for k, v in label_map["id2label"].items()}
    label2id  = label_map["label2id"]

    tokenizer = AutoTokenizer.from_pretrained(ADAPTER_PATH)
    base = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL,
        num_labels=len(id2label),
        id2label=id2label,
        label2id=label2id,
    )
    model = PeftModel.from_pretrained(base, ADAPTER_PATH)
    model = model.merge_and_unload()
    model.save_pretrained(MERGED_PATH)
    tokenizer.save_pretrained(MERGED_PATH)
    print(f"Merged model saved to {MERGED_PATH}")

    model.eval()
    model.to(device)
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
    probs      = torch.softmax(logits, dim=-1)[0]
    label_idx  = probs.argmax().item()
    confidence = probs[label_idx].item()
    return model.config.id2label[label_idx], round(confidence, 4)


def scan_file(
    go_file: Path,
    model,
    tokenizer,
    device: str,
    window: int,
    threshold: float,
) -> list[dict]:
    source = go_file.read_text(encoding="utf-8", errors="replace")
    source = _BLOCK_CMT_RE.sub("", source)
    source = _LINE_CMT_RE.sub("", source)
    lines = [l for l in source.splitlines() if l.strip()]
    findings = []
    seen_lines: set[int] = set()

    for start in range(len(lines) - window + 1):
        snippet = "\n".join(lines[start : start + window]).strip()
        if not snippet:
            continue
        if not _STATEMENT_RE.search(snippet):
            continue

        cwe, confidence = predict(snippet, model, tokenizer, device)

        if confidence >= threshold and start not in seen_lines:
            findings.append({
                "line_start": start + 1,
                "line_end":   start + window,
                "cwe":        cwe,
                "confidence": confidence,
                "snippet":    snippet,
            })
            for i in range(start, start + window):
                seen_lines.add(i)

    return findings


def print_findings(findings: list[dict], go_file: Path) -> None:
    if not findings:
        print(f"[gosec.ai] No findings in {go_file}")
        return

    print(f"\n[gosec.ai] {len(findings)} finding(s) in {go_file}\n")
    for f in findings:
        print(f"  Lines {f['line_start']}–{f['line_end']}  {f['cwe']}  (confidence: {f['confidence']:.2%})")
        for line in f["snippet"].splitlines():
            print(f"    {line}")
        print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="gosec.ai – CWE inference on a Go file or module")
    parser.add_argument("path",        type=Path,  help="Go source file or directory to scan")
    parser.add_argument("--threshold", type=float, default=0.85, help="Minimum confidence (default: 0.85)")
    parser.add_argument("--window",    type=int,   default=10,   help="Sliding window size in lines (default: 10)")
    args = parser.parse_args()

    if not args.path.exists():
        print(f"Path not found: {args.path}")
        raise SystemExit(1)

    if args.path.is_dir():
        go_files = sorted(args.path.rglob("*.go"))
    else:
        go_files = [args.path]

    if not go_files:
        print(f"No .go files found in {args.path}")
        raise SystemExit(1)

    print(f"Loading model from {ADAPTER_PATH} ...")
    model, tokenizer, device = load_model()
    print(f"Scanning {len(go_files)} file(s) (window={args.window}, threshold={args.threshold}) ...\n")

    total = 0
    for go_file in go_files:
        findings = scan_file(go_file, model, tokenizer, device, args.window, args.threshold)
        print_findings(findings, go_file)
        total += len(findings)

    if len(go_files) > 1:
        print(f"[gosec.ai] Total findings: {total} in {len(go_files)} files")
