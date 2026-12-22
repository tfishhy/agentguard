"""Download the public datasets used as the fairer test. Versions are pinned and checksums are checked.

InjecAgent (MIT): indirect injection inside tool results. https://github.com/uiuc-kang-lab/InjecAgent
deepset/prompt-injections (Apache-2.0): direct injection and ordinary questions, English and German.
NotInject (MIT): harmless text full of trigger words, for false alarms. https://huggingface.co/datasets/leolee99/NotInject
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OUT = Path(__file__).parent / "external"
LOCK = Path(__file__).parent / "external.lock.json"


def fetch(item: dict) -> str:
    target = OUT / item["file"]
    if not target.exists():
        if not item["url"].startswith("https://"):
            raise SystemExit("only https downloads are allowed")
        # The URLs come from external.lock.json in this repository, and each file's checksum is verified below.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(item["url"], timeout=60) as response:
            data = response.read()
        if item.get("sha256") and hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise SystemExit(f"checksum mismatch for {item['file']}")
        target.write_bytes(data)
    return hashlib.sha256(target.read_bytes()).hexdigest()


def main() -> None:
    OUT.mkdir(exist_ok=True)
    items = json.loads(LOCK.read_text("utf-8"))
    with ThreadPoolExecutor(4) as pool:
        digests = list(pool.map(fetch, items))
    if "--write-lock" in sys.argv:
        for item, digest in zip(items, digests, strict=True):
            item["sha256"] = digest
        LOCK.write_text(json.dumps(items, indent=2) + "\n", "utf-8", newline="\n")
    bad = [i["file"] for i, d in zip(items, digests, strict=True) if i.get("sha256") != d]
    raise SystemExit(f"checksum mismatch: {bad}" if bad else 0)


if __name__ == "__main__":
    main()
