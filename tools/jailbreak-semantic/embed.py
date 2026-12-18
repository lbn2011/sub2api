#!/usr/bin/env python3
"""Embed dataset texts with an OpenAI-compatible /embeddings endpoint.

Configuration (environment variables, or --env-file with KEY=VALUE lines):
  JAILBREAK_EMBED_BASE_URL  e.g. https://api.cloudflare.com/client/v4/accounts/<id>/ai/v1
  JAILBREAK_EMBED_API_KEY   bearer token
  JAILBREAK_EMBED_MODEL     default @cf/baai/bge-m3

If JAILBREAK_EMBED_BASE_URL is unset but CF_ACCOUNT_ID is present, the
Cloudflare Workers AI OpenAI-compatible base URL is derived from it.
Embeddings are cached in data/embeddings.npz keyed by sha256(model + text).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import requests

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
CACHE = DATA / "embeddings.npz"
META = DATA / "embedding_meta.json"
TIMINGS = DATA / "embed_timings.jsonl"


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def resolve_config() -> tuple[str, str, str]:
    base = os.environ.get("JAILBREAK_EMBED_BASE_URL", "").strip()
    account = os.environ.get("CF_ACCOUNT_ID", "").strip()
    if not base and account:
        base = f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1"
    if not base:
        raise SystemExit("JAILBREAK_EMBED_BASE_URL (or CF_ACCOUNT_ID) is required")
    key = (
        os.environ.get("JAILBREAK_EMBED_API_KEY")
        or os.environ.get("CF_TOKEN")
        or os.environ.get("CF_API_TOKEN")
        or ""
    ).strip()
    if not key:
        raise SystemExit("JAILBREAK_EMBED_API_KEY (or CF_TOKEN) is required")
    model = os.environ.get("JAILBREAK_EMBED_MODEL", "@cf/baai/bge-m3").strip()
    return base.rstrip("/"), key, model


def text_key(model: str, text: str) -> str:
    return hashlib.sha256((model + "\x00" + text).encode("utf-8")).hexdigest()


def load_cache() -> tuple[dict[str, int], np.ndarray | None]:
    if not CACHE.exists():
        return {}, None
    npz = np.load(CACHE, allow_pickle=False)
    keys = [str(k) for k in npz["keys"].tolist()]
    vectors = npz["vectors"]
    return {k: i for i, k in enumerate(keys)}, vectors


def save_cache(index: dict[str, int], vectors: np.ndarray | None, model: str, base: str) -> None:
    keys = sorted(index, key=lambda k: index[k])
    if vectors is not None:
        ordered = vectors[[index[k] for k in keys]]
    else:
        ordered = np.zeros((0, 0), dtype=np.float32)
    np.savez(CACHE, keys=np.array(keys, dtype=np.str_), vectors=ordered.astype(np.float32))
    META.write_text(
        json.dumps(
            {
                "model": model,
                "base_url": base,
                "dim": int(ordered.shape[1]) if ordered.ndim == 2 and ordered.size else 0,
                "count": len(keys),
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def embed_batch(base: str, key: str, model: str, batch: list[str], timeout: int = 120) -> np.ndarray:
    url = f"{base}/embeddings"
    payload = {"model": model, "input": batch}
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            started = time.perf_counter()
            resp = requests.post(
                url,
                json=payload,
                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                timeout=timeout,
            )
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            if resp.status_code >= 400:
                raise RuntimeError(f"http {resp.status_code}: {resp.text[:300]}")
            data = resp.json()["data"]
            if len(data) != len(batch):
                raise RuntimeError(f"expected {len(batch)} embeddings, got {len(data)}")
            data = sorted(data, key=lambda item: item.get("index", 0))
            with TIMINGS.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "batch": len(batch), "ms": elapsed_ms}
                    )
                    + "\n"
                )
            return np.asarray([item["embedding"] for item in data], dtype=np.float32)
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            wait = 2**attempt
            print(f"  batch failed (attempt {attempt + 1}): {exc}; retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise SystemExit(f"embedding failed: {last_error}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--workers", type=int, default=4, help="concurrent batch requests")
    parser.add_argument("--max-chars", type=int, default=24000, help="max characters per request (token budget guard)")
    parser.add_argument("--limit", type=int, default=0, help="embed at most N texts (debug)")
    args = parser.parse_args(argv[1:])

    if args.env_file:
        load_env_file(args.env_file)
    base, key, model = resolve_config()

    dataset_path = DATA / "dataset.jsonl"
    rows = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    texts = [row["text"] for row in rows]
    if args.limit:
        texts = texts[: args.limit]

    index, vectors = load_cache()
    pending: list[tuple[str, str]] = []
    seen: set[str] = set()
    for text in texts:
        k = text_key(model, text)
        if k in index or k in seen:
            continue
        seen.add(k)
        pending.append((k, text))

    print(f"dataset texts={len(texts)} cached={len(index)} pending={len(pending)} model={model}")
    batches: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    chars = 0
    for item in pending:
        length = len(item[1])
        if current and (len(current) >= args.batch_size or chars + length > args.max_chars):
            batches.append(current)
            current, chars = [], 0
        current.append(item)
        chars += length
    if current:
        batches.append(current)
    done = 0

    def embed_one(batch: list[tuple[str, str]]) -> np.ndarray:
        return embed_batch(base, key, model, [t for _, t in batch])

    if batches:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            for batch, vecs in zip(batches, pool.map(embed_one, batches)):
                if vectors is None:
                    vectors = vecs
                else:
                    vectors = np.vstack([vectors, vecs])
                for offset, (k, _) in enumerate(batch):
                    index[k] = vectors.shape[0] - len(batch) + offset
                save_cache(index, vectors, model, base)
                done += len(batch)
                print(f"  embedded {done}/{len(pending)}")

    save_cache(index, vectors, model, base)
    print(f"cache: {CACHE.relative_to(ROOT)} ({len(index)} vectors, dim={vectors.shape[1] if vectors is not None else 0})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
