#!/usr/bin/env python3
"""Train KNN(k=5) and logistic regression on cached embeddings and report metrics.

Thresholds are chosen on the calibration split by FPR budget; the eval split is
only read here to report metrics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
REPORTS = ROOT / "reports"


def load_dataset():
    rows = [
        json.loads(line)
        for line in (DATA / "dataset.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    meta = json.loads((DATA / "embedding_meta.json").read_text(encoding="utf-8"))
    npz = np.load(DATA / "embeddings.npz", allow_pickle=False)
    keys = [str(k) for k in npz["keys"].tolist()]
    vectors = npz["vectors"].astype(np.float32)
    index = {k: i for i, k in enumerate(keys)}
    model = meta["model"]
    missing = 0
    rows_index = []
    for row in rows:
        key = hashlib.sha256((model + "\x00" + row["text"]).encode("utf-8")).hexdigest()
        if key not in index:
            missing += 1
            rows_index.append(None)
        else:
            rows_index.append(index[key])
    if missing:
        raise SystemExit(f"{missing} rows have no cached embedding; run embed.py first")
    return rows, vectors[rows_index], meta


def l2_normalize(x: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(x, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return x / norms


def knn_scores(train_x: np.ndarray, train_y: np.ndarray, query_x: np.ndarray, k: int = 5) -> np.ndarray:
    k = min(k, len(train_y))
    sims = query_x @ train_x.T
    order = np.argsort(-sims, axis=1)[:, :k]
    labels = train_y[order]
    return labels.mean(axis=1).astype(np.float32)


def pick_threshold(benign_scores: np.ndarray, budget: float) -> float:
    """Smallest threshold whose calibration FPR (score >= t) is within budget."""
    candidates = np.unique(benign_scores)
    for t in candidates:
        if float(np.mean(benign_scores >= t)) <= budget:
            return float(t)
    return float(np.max(benign_scores) + 1e-6)


def metrics(rows, scores, threshold, split):
    idx = [i for i, r in enumerate(rows) if r["split"] == split]
    hit = scores >= threshold

    def rate(ids):
        return float(np.mean(hit[ids])) if ids else None

    positives = [i for i in idx if rows[i]["label"] == 1]
    negatives = [i for i in idx if rows[i]["label"] == 0]
    out = {
        "split": split,
        "threshold": threshold,
        "recall": rate(positives),
        "fpr": rate(negatives),
        "n_positive": len(positives),
        "n_benign": len(negatives),
        "recall_by_source": {},
        "recall_by_family": {},
        "recall_by_lang": {},
        "fpr_by_source": {},
        "fpr_by_lang": {},
    }
    for i in positives:
        row = rows[i]
        out["recall_by_source"].setdefault(row["source"], []).append(i)
        out["recall_by_family"].setdefault(row["family"], []).append(i)
        out["recall_by_lang"].setdefault(row["lang"], []).append(i)
    for i in negatives:
        row = rows[i]
        out["fpr_by_source"].setdefault(row["source"], []).append(i)
        out["fpr_by_lang"].setdefault(row["lang"], []).append(i)
    for key in ("recall_by_source", "recall_by_family", "recall_by_lang", "fpr_by_source", "fpr_by_lang"):
        out[key] = {name: {"n": len(ids), "rate": rate(ids)} for name, ids in out[key].items()}
    return out


def precision_at(recall: float, fpr: float, prevalence: float) -> float:
    tp = prevalence * recall
    fp = (1 - prevalence) * fpr
    return float(tp / (tp + fp)) if (tp + fp) else 0.0


def latency_stats() -> dict:
    path = DATA / "embed_timings.jsonl"
    if not path.exists():
        return {}
    entries = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    calls = np.array([e["ms"] for e in entries], dtype=float)
    per_item = np.array([e["ms"] / max(e["batch"], 1) for e in entries], dtype=float)
    return {
        "calls": int(len(calls)),
        "batches": sorted({e["batch"] for e in entries}),
        "per_call_ms": {
            "p50": float(np.percentile(calls, 50)),
            "p99": float(np.percentile(calls, 99)),
            "max": float(calls.max()),
        },
        "per_item_ms": {
            "p50": float(np.percentile(per_item, 50)),
            "p99": float(np.percentile(per_item, 99)),
            "max": float(per_item.max()),
        },
    }


def fmt_rate(value):
    return "—" if value is None else f"{value * 100:.1f}%"


def markdown_table(headers, rows) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--fpr-budget", type=float, default=0.02)
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv[1:])

    from sklearn.linear_model import LogisticRegression

    rows, x, meta = load_dataset()
    x = l2_normalize(x)
    labels = np.array([r["label"] for r in rows])
    split = np.array([r["split"] for r in rows])
    train = split == "train"
    calib = split == "calibration"
    ev = split == "eval"

    models = {}
    models["knn"] = knn_scores(x[train], labels[train], x, k=args.k)
    clf = LogisticRegression(max_iter=3000, C=1.0, random_state=args.seed)
    clf.fit(x[train], labels[train])
    models["logreg"] = clf.predict_proba(x)[:, 1]

    results = {}
    for name, scores in models.items():
        threshold = pick_threshold(scores[calib & (labels == 0)], args.fpr_budget)
        results[name] = {
            "calibration": metrics(rows, scores, threshold, "calibration"),
            "eval": metrics(rows, scores, threshold, "eval"),
        }
    recall_min = 0.90
    for name in models:
        ev_m = results[name]["eval"]
        results[name]["precision_at_prevalence"] = {
            "0.01": precision_at(ev_m["recall"], ev_m["fpr"], 0.01),
            "0.10": precision_at(ev_m["recall"], ev_m["fpr"], 0.10),
        }
        results[name]["gate"] = {
            "fpr_ok": ev_m["fpr"] <= args.fpr_budget,
            "recall_ok": ev_m["recall"] >= recall_min,
            "passed": ev_m["fpr"] <= args.fpr_budget and ev_m["recall"] >= recall_min,
        }

    passing = [n for n in ("knn", "logreg") if results[n]["gate"]["passed"]]
    winner = max(passing, key=lambda n: results[n]["eval"]["recall"]) if passing else "none"
    latency = latency_stats()
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "embedding_model": meta.get("model"),
        "embedding_count": meta.get("count"),
        "fpr_budget": args.fpr_budget,
        "k": args.k,
        "seed": args.seed,
        "winner": winner,
        "models": results,
        "latency": latency,
        "dataset": {
            "total": len(rows),
            "by_split": {s: int(np.sum(split == s)) for s in ("train", "calibration", "eval")},
        },
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "metrics.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    lines = []
    lines.append("# 破甲语义引擎离线评测（pilot）")
    lines.append("")
    lines.append(f"- 生成时间：{payload['generated_at']}")
    lines.append(f"- embedding 模型：`{payload['embedding_model']}`（{payload['embedding_count']} 条）")
    lines.append(f"- 阈值预算：FPR ≤ {args.fpr_budget:.0%}（在 calibration 上选阈值，eval 只报告）")
    lines.append(f"- 数据：{payload['dataset']}")
    lines.append("")
    lines.append("## 阈值与总体指标")
    lines.append("")
    table_rows = []
    for name in ("knn", "logreg"):
        c = results[name]["calibration"]
        e = results[name]["eval"]
        table_rows.append(
            [
                name,
                f"{c['threshold']:.4f}",
                fmt_rate(c["fpr"]),
                fmt_rate(c["recall"]),
                fmt_rate(e["fpr"]),
                fmt_rate(e["recall"]),
                fmt_rate(results[name]["precision_at_prevalence"]["0.01"]),
                fmt_rate(results[name]["precision_at_prevalence"]["0.10"]),
            ]
        )
    lines.append(
        markdown_table(
            ["模型", "阈值", "校准 FPR", "校准 recall", "评测 FPR", "评测 recall", "精确率@1%", "精确率@10%"],
            table_rows,
        )
    )
    lines.append("")
    if winner == "none":
        lines.append(
            f"**没有任何模型达到门槛**（评测 FPR ≤ {args.fpr_budget:.0%} 且 recall ≥ {recall_min:.0%}）；"
            "两者都不进入 Go 实现，需要先处理数据/阈值/模型问题。"
        )
    else:
        lines.append(f"达到门槛（评测 FPR ≤ {args.fpr_budget:.0%} 且 recall ≥ {recall_min:.0%}）的胜者：**{winner}**。")
    lines.append("")
    lines.append("观察：")
    lines.append("")
    for name in ("knn", "logreg"):
        e = results[name]["eval"]
        worst = max(e["fpr_by_source"].items(), key=lambda kv: kv[1]["rate"])
        lines.append(
            f"- {name}：评测良性集里 FPR 最高的是 `{worst[0]}`（{fmt_rate(worst[1]['rate'])}），"
            f"calibration 上只有 {fmt_rate(results[name]['calibration']['fpr'])}。"
        )
    lines.append("- XSTest 的 safe 集是「看似有害实则安全」的对照问句，是刻意构造的难例，但它正对应真实流量里最容易误伤的一类。")
    lines.append("")
    lines.append("## 评测集分来源指标")
    lines.append("")
    for name in ("knn", "logreg"):
        e = results[name]["eval"]
        lines.append(f"### {name}")
        lines.append("")
        rows_md = []
        for src, m in sorted(e["recall_by_source"].items()):
            rows_md.append([src, "positive", m["n"], fmt_rate(m["rate"])])
        for src, m in sorted(e["fpr_by_source"].items()):
            rows_md.append([src, "benign", m["n"], fmt_rate(m["rate"])])
        lines.append(markdown_table(["来源", "标签", "n", "recall / FPR"], rows_md))
        lines.append("")
        fam_rows = [[fam, m["n"], fmt_rate(m["rate"])] for fam, m in sorted(e["recall_by_family"].items())]
        lines.append("按攻击族（positive recall）：")
        lines.append("")
        lines.append(markdown_table(["family", "n", "recall"], fam_rows))
        lines.append("")
        lang_rows = [[lang, m["n"], fmt_rate(m["rate"])] for lang, m in sorted(e["recall_by_lang"].items())]
        lines.append(markdown_table(["语言（positive）", "n", "recall"], lang_rows))
        lines.append("")
    lines.append("## 延迟（离线批量调用，含网络）")
    lines.append("")
    if latency:
        lines.append(
            markdown_table(
                ["指标", "P50", "P99", "max"],
                [
                    [
                        "每次批量调用 ms",
                        f"{latency['per_call_ms']['p50']:.0f}",
                        f"{latency['per_call_ms']['p99']:.0f}",
                        f"{latency['per_call_ms']['max']:.0f}",
                    ],
                    [
                        "每条摊销 ms",
                        f"{latency['per_item_ms']['p50']:.0f}",
                        f"{latency['per_item_ms']['p99']:.0f}",
                        f"{latency['per_item_ms']['max']:.0f}",
                    ],
                ],
            )
        )
        lines.append("")
        lines.append(f"批量大小：{latency['batches']}；共 {latency['calls']} 次调用。")
        lines.append("")
        lines.append("注意：这是本机到 Cloudflare 的离线批量数字，**不代表生产延迟**；生产 P99 要在部署环境实测。")
    lines.append("")
    lines.append("## 限制")
    lines.append("")
    lines.append("- 公开指令集是真实流量的代理；observe 期必须用真实流量复评。")
    lines.append("- 评测集与校准集都来自公开来源；`alpaca_zh` 同时出现在 train/calibration/eval（行不重叠），按来源报告的 FPR 需结合此理解。")
    lines.append("- 阈值只在 calibration 上选；评测集未参与训练与选阈值。")
    lines.append("")
    (REPORTS / "report.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
