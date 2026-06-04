"""Preprocessing pipeline: merge raw CSVs and build train/val/test splits.
  1. Load all CSVs from data/raw/
  2. Remove gosec line-number prefixes without touching indentation
  3. Remove Go comments
  4. Drop snippets exceeding MAX_LINES
  5. Filter to KEEP_CLASSES, cap at CAP per class
  6. Add integer label column
  7. 80/10/10 split to train.csv, val.csv, test.csv
  8. Write dataset.csv and label_map.json
"""

from __future__ import annotations

import json
import os
import re
import logging
import pandas as pd
from pathlib import Path
from dotenv import load_dotenv
from sklearn.model_selection import train_test_split

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

RAW_DIR      = Path("data/raw")
OUTPUT_PATH  = Path("data/processed/dataset.csv")
KEEP_CLASSES = set(os.getenv("KEEP_CLASSES", "").split(",")) - {""}
CAP          = int(os.getenv("CAP", 1000))
MAX_LINES    = int(os.getenv("MAX_LINES", 20))

LINE_NUM_RE  = re.compile(r"^\d+: ?", re.MULTILINE)
BLOCK_CMT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_CMT_RE  = re.compile(r"//[^\n]*")


def clean_snippet(snippet: str) -> str:
    snippet = LINE_NUM_RE.sub("", snippet)
    snippet = BLOCK_CMT_RE.sub("", snippet)
    snippet = LINE_CMT_RE.sub("", snippet)
    lines = [l for l in snippet.splitlines() if l.strip()]
    snippet = "\n".join(lines)
    snippet = re.sub(r"\n{3,}", "\n\n", snippet)
    return snippet.strip()


def load_raw() -> pd.DataFrame:
    dfs = []
    for path in sorted(RAW_DIR.glob("*.csv")):
        df = pd.read_csv(path)
        dfs.append(df)
        log.info("Loaded %s: %d rows", path.name, len(df))
    return pd.concat(dfs, ignore_index=True)


if __name__ == "__main__":
    log.info("KEEP_CLASSES: %s", sorted(KEEP_CLASSES))
    log.info("CAP: %d  MAX_LINES: %d", CAP, MAX_LINES)

    data = load_raw()

    before = len(data)
    data = data[data["cwe_id"].notna() & (data["cwe_id"] != "") & data["snippet"].notna()]
    log.info("Dropped %d rows with missing cwe_id or snippet", before - len(data))

    data["snippet"] = data["snippet"].apply(clean_snippet)

    empty = (data["snippet"] == "").sum()
    if empty:
        log.warning("Dropping %d rows with empty snippet after cleaning", empty)
        data = data[data["snippet"] != ""]

    too_long = (data["snippet"].str.count("\n") + 1 > MAX_LINES).sum()
    data = data[data["snippet"].str.count("\n") + 1 <= MAX_LINES]
    log.info("Dropped %d snippets exceeding %d lines", too_long, MAX_LINES)

    data = data[data["cwe_id"].isin(KEEP_CLASSES)]

    data = (
        data.sample(frac=1, random_state=42)
        .groupby("cwe_id")
        .head(CAP)
        .reset_index(drop=True)
    )
    log.info("After cap:\n%s", data["cwe_id"].value_counts().to_string())

    label2id = {cwe: i for i, cwe in enumerate(sorted(KEEP_CLASSES))}
    id2label = {i: cwe for cwe, i in label2id.items()}
    data["label"] = data["cwe_id"].map(label2id)

    train, tmp  = train_test_split(data, test_size=0.2, stratify=data["label"], random_state=42)
    val, test   = train_test_split(tmp,  test_size=0.5, stratify=tmp["label"],  random_state=42)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    cols = ["cwe_id", "label", "snippet"]
    data[cols].to_csv(OUTPUT_PATH, index=False)

    for split, name in [(train, "train"), (val, "val"), (test, "test")]:
        path = OUTPUT_PATH.parent / f"{name}.csv"
        split[cols].to_csv(path, index=False)
        log.info("%s: %d rows → %s", name, len(split), path)

    label_map_path = OUTPUT_PATH.parent / "label_map.json"
    label_map_path.write_text(json.dumps({"label2id": label2id, "id2label": id2label}, indent=2))

    log.info("Wrote label map to %s", label_map_path)
    log.info("Final distribution:\n%s", data["cwe_id"].value_counts().to_string())
