#!/usr/bin/env python3
"""Export the logistic-regression classifier as the Go go:embed artifact.

The Go semantic engine loads this file; rerun after retraining.
Writes backend/internal/securityaudit/jailbreak_semantic_model.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression

from evaluate import l2_normalize, load_dataset, pick_threshold

ROOT = Path(__file__).resolve().parent
DEFAULT_OUT = ROOT.parents[1] / "backend" / "internal" / "securityaudit" / "jailbreak_semantic_model.json"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--fpr-budget", type=float, default=0.02)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    rows, x, meta = load_dataset()
    x = l2_normalize(x)
    labels = np.array([r["label"] for r in rows])
    split = np.array([r["split"] for r in rows])
    train = split == "train"
    calib = split == "calibration"
    ev = split == "eval"

    clf = LogisticRegression(max_iter=3000, C=1.0, random_state=args.seed)
    clf.fit(x[train], labels[train])
    scores = clf.predict_proba(x)[:, 1]
    threshold = pick_threshold(scores[calib & (labels == 0)], args.fpr_budget)

    def rate(ids: np.ndarray, hit: np.ndarray) -> float:
        return float(np.mean(hit[ids])) if len(ids) else 0.0

    hit = scores >= threshold
    ev_pos = ev & (labels == 1)
    ev_neg = ev & (labels == 0)
    artifact = {
        "version": "pilot-logreg-v1",
        "type": "logistic_regression",
        "embedding_model": meta.get("model"),
        "dim": int(x.shape[1]),
        "weights": [round(float(w), 8) for w in clf.coef_[0]],
        "intercept": round(float(clf.intercept_[0]), 8),
        "threshold": round(float(threshold), 6),
        "fpr_budget": args.fpr_budget,
        # Release approval is separate from training/calibration. Pilot exports
        # cannot change gateway decisions even when an administrator enables it.
        "blocking_approved": False,
        "eval": {
            "recall": round(rate(ev_pos, hit), 4),
            "fpr": round(rate(ev_neg, hit), 4),
        },
        "note": "Pilot artifact: offline eval did not meet the gate (FPR<=2% and recall>=90%); engine stays default-off.",
    }
    payload = json.dumps(artifact, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    artifact["version"] = f"pilot-logreg-v1-{digest}"
    payload = json.dumps(artifact, ensure_ascii=False, separators=(",", ":"))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(payload + "\n", encoding="utf-8")
    print(f"wrote {args.out} ({len(payload)} bytes), threshold={threshold:.4f}, eval recall={artifact['eval']['recall']}, eval fpr={artifact['eval']['fpr']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
