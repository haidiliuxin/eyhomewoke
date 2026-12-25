"""Extract PE control vectors from installed products, without storing paths."""
import hashlib
import json
import random
import sys
from pathlib import Path
from engine.pe_model import features


def collect(root, group, limit, out):
    paths = sorted(p for p in root.rglob("*") if p.suffix.lower() in (".exe",".pyd",".dll"))
    random.Random(817).shuffle(paths)
    n = 0
    for p in paths:
        if n >= limit:
            break
        if not p.is_file() or p.is_symlink() or p.stat().st_size > 2**21:
            continue
        buf = p.read_bytes()
        x = features(buf)
        if x is not None:
            print(json.dumps([group,"",hashlib.sha256(buf).hexdigest(),"pe",x]),file=out)
            n += 1
    print(group,n)


if __name__ == "__main__":
    with Path(sys.argv[1]).open("x",encoding="ascii") as out:
        collect(Path(sys.base_prefix)/"DLLs","python",100,out)
        collect(Path("C:/Program Files/Git"),"git",250,out)
        collect(Path(".deps/PySide6"),"qt",200,out)
    folder = Path(sys.argv[1]).parent
    with (folder/"pe-extra.jsonl").open("x",encoding="ascii") as out:
        for group in ("dotnet","Java","Eclipse Adoptium","Microsoft Office"):
            collect(Path("C:/Program Files")/group,group,180,out)
    with (folder/"pe-other.jsonl").open("x",encoding="ascii") as out:
        for group in ("PowerShell","LLVM","Microsoft Visual Studio"):
            collect(Path("C:/Program Files")/group,group,140,out)
        for group in ("Windows Kits","VMware","Microsoft.NET","Adobe"):
            collect(Path("C:/Program Files (x86)")/group,group,140,out)
