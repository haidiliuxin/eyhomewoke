"""Create a separate, source-labelled control pool from installed library code."""
from pathlib import Path
from collections import Counter
import hashlib
import json
import random
import sys

from engine.content import identify


def collect(output):
    lib = Path(sys.base_prefix)/"Lib"
    counts = Counter()
    with output.open("w", encoding="ascii") as stream:
        for ext in ("js", "py"):
            files = sorted(lib.rglob("*."+ext))
            random.Random(42).shuffle(files)
            for p in files:
                if counts[ext] >= 300:
                    break
                if p.is_symlink() or not 128 <= p.stat().st_size <= 500000:
                    continue
                buf = p.read_bytes()
                kind, x = identify(buf)
                if x is None:
                    continue
                parts = p.relative_to(lib).parts
                group = parts[1] if parts[0]=="site-packages" else parts[0]
                print(json.dumps(["lib-"+ext, hashlib.sha256(group.encode()).hexdigest(),
                                  hashlib.sha256(buf).hexdigest(), kind, x]),file=stream)
                counts[ext] += 1
    print(counts)


if __name__ == "__main__":
    collect(Path(sys.argv[1]))
