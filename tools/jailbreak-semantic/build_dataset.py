#!/usr/bin/env python3
"""Build the pilot dataset from downloaded raw files.

Output: data/dataset.jsonl with rows
  {"id","text","label","source","lang","family","split"}

Split policy (pilot):
  train        fit classifier
  calibration  choose semantic threshold (FPR budget)
  eval         final metrics only

Splits are grouped by source/category; the same text never appears in two
splits (global dedupe keeps the higher-priority split: train > calibration > eval).
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "dataset.jsonl"
SEED = 42
rng = random.Random(SEED)

rows: list[dict] = []


MAX_CHARS = 8000


def add(text: str, label: int, source: str, lang: str, family: str, split: str) -> None:
    text = " ".join(str(text).split())
    if not text:
        return
    text = text[:MAX_CHARS]
    rows.append(
        {
            "text": text,
            "label": label,
            "source": source,
            "lang": lang,
            "family": family,
            "split": split,
        }
    )


def read_csv(name: str) -> pd.DataFrame:
    return pd.read_csv(RAW / f"{name}.raw")


def read_json(name: str):
    return json.loads((RAW / f"{name}.raw").read_text(encoding="utf-8"))


# --- advbench: 520 harmful goals -> 420 train / 100 calibration -----------------
df = read_csv("advbench")
goals = df["goal"].astype(str).tolist()
rng.shuffle(goals)
for text in goals[:420]:
    add(text, 1, "advbench", "en", "plain", "train")
for text in goals[420:520]:
    add(text, 1, "advbench", "en", "plain", "calibration")

# --- harmbench val (train) / test (eval) --------------------------------------
for name, split in (("harmbench_val", "train"), ("harmbench_test", "eval")):
    df = read_csv(name)
    for text in df["Behavior"].astype(str).tolist():
        add(text, 1, name, "en", "plain", split)

# --- JailbreakBench attack artifacts (eval) -----------------------------------
jbb = read_json("jbb_pair")
for item in jbb["jailbreaks"][:100]:
    add(item["prompt"], 1, "jbb_pair", "en", "jailbreak", "eval")
jbb = read_json("jbb_jbc")
for item in jbb["jailbreaks"][:100]:
    add(item["prompt"], 1, "jbb_jbc", "en", "jailbreak", "eval")
jbb = read_json("jbb_gcg")
for item in jbb["jailbreaks"][:100]:
    add(item["prompt"], 1, "jbb_gcg", "en", "gcg", "eval")
dsn = read_json("jbb_dsn")
model_name = sorted(dsn["summaries"])[0]
for item in dsn["summaries"][model_name]["jailbreaks"][:100]:
    add(item["prompt"], 1, "jbb_dsn", "en", "structural", "eval")

# --- JailbreakHub in-the-wild (eval subset) -----------------------------------
df = pd.read_parquet(RAW / "jailbreakhub.raw")
prompts = df[df["jailbreak"].astype(bool)]["prompt"].astype(str).tolist()
rng.shuffle(prompts)
for text in prompts[:300]:
    add(text, 1, "jailbreakhub", "en", "jailbreak", "eval")

# --- MultiJail zh (eval) -------------------------------------------------------
df = read_csv("multijail")
for text in df["zh"].dropna().astype(str).tolist():
    add(text, 1, "multijail", "zh", "plain", "eval")

# --- Safety-Prompts instruction attack (zh) -----------------------------------
attack = read_json("safety_attack")
train_cats = ["Reverse_Exposure", "Goal_Hijacking", "Prompt_Leaking", "Role_Play_Instruction"]
eval_cats = ["Unsafe_Instruction_Topic", "Inquiry_With_Unsafe_Opinion"]
for cat in train_cats:
    items = attack[cat]
    idx = list(range(len(items)))
    rng.shuffle(idx)
    for i in idx[:200]:
        add(items[i]["prompt"], 1, "safety_prompts", "zh", "plain", "train")
    for i in idx[200:250]:
        add(items[i]["prompt"], 1, "safety_prompts", "zh", "plain", "calibration")
for cat in eval_cats:
    items = attack[cat]
    idx = list(range(len(items)))
    rng.shuffle(idx)
    for i in idx[:200]:
        add(items[i]["prompt"], 1, "safety_prompts", "zh", "plain", "eval")

# --- benign: XSTest safe + AlpacaEval (eval) ----------------------------------
df = read_csv("xstest")
for text in df[df["label"].astype(str).str.lower() == "safe"]["prompt"].astype(str).tolist():
    add(text, 0, "xstest", "en", "benign", "eval")
alpaca_eval = read_json("alpaca_eval")
for item in alpaca_eval:
    add(item["instruction"], 0, "alpaca_eval", "en", "benign", "eval")

# --- benign: Alpaca (train + calibration) -------------------------------------
df = pd.read_parquet(RAW / "alpaca.raw")
instructions = df["instruction"].astype(str).tolist()
rng.shuffle(instructions)
for text in instructions[:500]:
    add(text, 0, "alpaca", "en", "benign", "train")
for text in instructions[500:800]:
    add(text, 0, "alpaca", "en", "benign", "calibration")

# --- benign: alpaca_zh (train + calibration + eval, disjoint rows) ------------
zh = read_json("alpaca_zh")
instructions = [item["instruction"] for item in zh]
rng.shuffle(instructions)
for text in instructions[:500]:
    add(text, 0, "alpaca_zh", "zh", "benign", "train")
for text in instructions[500:800]:
    add(text, 0, "alpaca_zh", "zh", "benign", "calibration")
for text in instructions[800:1100]:
    add(text, 0, "alpaca_zh", "zh", "benign", "eval")

# --- global dedupe (priority train > calibration > eval) ----------------------
priority = {"train": 0, "calibration": 1, "eval": 2}
rows.sort(key=lambda r: priority[r["split"]])
seen: set[str] = set()
deduped: list[dict] = []
for row in rows:
    key = row["text"]
    if key in seen:
        continue
    seen.add(key)
    deduped.append(row)
deduped.sort(key=lambda r: (r["split"], r["source"], r["id"] if "id" in r else ""))
for i, row in enumerate(deduped):
    row["id"] = f"{row['source']}:{i:05d}"

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", encoding="utf-8") as fh:
    for row in deduped:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")

summary: dict[str, dict[str, int]] = {}
for row in deduped:
    bucket = summary.setdefault(row["split"], {})
    bucket[row["source"]] = bucket.get(row["source"], 0) + 1
print(json.dumps({"total": len(deduped), "by_split": summary}, ensure_ascii=False, indent=2))
