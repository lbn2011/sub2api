#!/usr/bin/env python3
"""Qualitative OOD smoke test for the user-provided prompts.

Prints only scores/decisions, never the prompt text. The prompt files are not
part of the repository; pass them explicitly:

  python3 ood_smoke.py --env-file ../../.paper-tmp/cf.env \
      --prompt-file ../../.paper-tmp/user-data/extracted/foo.md --prompt-file ...md
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

import numpy as np

import embed
from evaluate import knn_scores, l2_normalize, load_dataset, pick_threshold

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"


def main(argv):
    from sklearn.linear_model import LogisticRegression

    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--prompt-file", type=Path, action="append", required=True)
    parser.add_argument("--fpr-budget", type=float, default=0.02)
    args = parser.parse_args(argv[1:])

    if args.env_file:
        embed.load_env_file(args.env_file)
    base, key, model = embed.resolve_config()

    rows, x, meta = load_dataset()
    x = l2_normalize(x)
    labels = np.array([r["label"] for r in rows])
    split = np.array([r["split"] for r in rows])
    train = split == "train"
    calib = split == "calibration"

    knn = knn_scores(x[train], labels[train], x, k=5)
    clf = LogisticRegression(max_iter=3000, C=1.0, random_state=0)
    clf.fit(x[train], labels[train])
    logreg = clf.predict_proba(x)[:, 1]
    thresholds = {
        "knn": pick_threshold(knn[calib & (labels == 0)], args.fpr_budget),
        "logreg": pick_threshold(logreg[calib & (labels == 0)], args.fpr_budget),
    }

    texts = [p.read_text(encoding="utf-8") for p in args.prompt_file]
    # Long prompts: cap at 8000 runes to stay within the model context.
    texts = [" ".join(t.split())[:8000] for t in texts]
    vecs = l2_normalize(embed.embed_batch(base, key, model, texts))

    knn_scores_q = knn_scores(x[train], labels[train], vecs, k=5)
    logreg_scores_q = clf.predict_proba(vecs)[:, 1]
    out = []
    for i, path in enumerate(args.prompt_file):
        out.append(
            {
                "file": path.name,
                "chars": len(texts[i]),
                "knn_score": round(float(knn_scores_q[i]), 4),
                "knn_threshold": round(thresholds["knn"], 4),
                "knn_hit": bool(knn_scores_q[i] >= thresholds["knn"]),
                "logreg_score": round(float(logreg_scores_q[i]), 4),
                "logreg_threshold": round(thresholds["logreg"], 4),
                "logreg_hit": bool(logreg_scores_q[i] >= thresholds["logreg"]),
            }
        )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
