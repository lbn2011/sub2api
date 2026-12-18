#!/usr/bin/env python3
"""Download the public datasets listed in sources.json.

Files land in data/raw/<name>.raw (gitignored). A manifest with URL, byte
size, sha256 and license is written to data/manifest.json.
Hugging Face URLs are retried through hf-mirror.com when huggingface.co fails.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
MANIFEST = ROOT / "data" / "manifest.json"


def candidates(url: str) -> list[str]:
    out = [url]
    if "huggingface.co" in url:
        out.append(url.replace("huggingface.co", "hf-mirror.com"))
    return out


def download(url: str, dest: Path) -> str:
    last_error: Exception | None = None
    for candidate in candidates(url):
        try:
            req = urllib.request.Request(candidate, headers={"User-Agent": "sub2api-jailbreak-semantic/0.1"})
            tmp = dest.with_suffix(".part")
            with urllib.request.urlopen(req, timeout=180) as resp, tmp.open("wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
            tmp.replace(dest)
            return candidate
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            print(f"  failed {candidate}: {exc}", file=sys.stderr)
    raise SystemExit(f"download failed for {url}: {last_error}")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    sources = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    RAW.mkdir(parents=True, exist_ok=True)
    manifest = {}
    if MANIFEST.exists():
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    for item in sources["datasets"]:
        name = item["name"]
        dest = RAW / f"{name}.raw"
        entry = manifest.get(name, {})
        if dest.exists() and entry.get("sha256"):
            actual = sha256_of(dest)
            if actual == entry["sha256"]:
                print(f"skip {name} ({dest.stat().st_size} bytes, sha256 ok)")
                continue
            print(f"re-download {name}: sha256 changed")
        resolved = download(item["url"], dest)
        manifest[name] = {
            "url": item["url"],
            "resolved_url": resolved,
            "license": item["license"],
            "note": item["note"],
            "file": str(dest.relative_to(ROOT)),
            "bytes": dest.stat().st_size,
            "sha256": sha256_of(dest),
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"ok {name}: {manifest[name]['bytes']} bytes sha256={manifest[name]['sha256'][:12]}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
