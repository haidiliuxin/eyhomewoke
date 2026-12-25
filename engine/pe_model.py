"""PE structural features and portable ExtraTrees inference. No executable model files."""
import hashlib
import json
import math
from array import array
from collections import Counter
from pathlib import Path

APIS = b"virtualalloc virtualprotect writeprocessmemory createremotethread openprocess loadlibrary getprocaddress getmodulehandle createprocess shellexecute regsetvalue createservice internetopen urlDownloadToFile winhttp cryptdecrypt isdebuggerpresent socket connect getasynckeystate getstartupinfo getlasterror getcommandline exitprocess".lower().split()


def features(data):
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    def num(pos, size=4):
        return int.from_bytes(data[pos:pos+size], "little")

    pe = num(60)
    if pe < 64 or pe + 24 > len(data) or data[pe:pe+4] != b"PE\0\0":
        return None
    n, opt = num(pe+6, 2), num(pe+20, 2)
    table = pe + 24 + opt
    if not 1 <= n <= 96 or opt < 72 or table + n*40 > len(data):
        return None
    magic = num(pe+24, 2)
    if magic not in (267, 523):
        return None
    entropies, ratios = [], []
    writable_code = executable = end = 0
    for off in range(table, table+n*40, 40):
        size, start, flags = num(off+16), num(off+20), num(off+36)
        if size and start + size > len(data):
            return None
        if size:
            end = max(end, start + size)
        sec = data[start:start+min(size, 65536)]
        probs = (count/len(sec) for count in Counter(sec).values())
        entropies.append(-sum(p*math.log2(p) for p in probs))
        ratios.append(math.log2((1+num(off+8))/(1+size)))
        executable += bool(flags & 0x20000000)
        writable_code += (flags & 0xa0000000) == 0xa0000000
    # Bound feature cost even for oversized overlays.
    view = data if len(data) <= 2097152 else data[:1048576]+data[-1048576:]
    hist = Counter(view)
    lower = view.lower()
    return [math.log2(len(data)), n, magic, num(pe+22, 2), num(pe+92, 2),
            num(pe+94, 2), executable, writable_code, (len(data)-end)/len(data),
            min(entropies), max(entropies), sum(entropies)/n, min(ratios), max(ratios),
            *[hist[i]/len(view) for i in range(256)], *[int(a in lower) for a in APIS]]


class Model:
    def __init__(self, path):
        raw = Path(path).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()[:16]
        doc = json.loads(raw)
        self.schema = doc["schema"]
        self.pdf = None
        self.pdf_threshold = 0.5
        if self.schema in ("hybrid-v1", "hybrid-v2"):
            self.id = "ml:" + self.schema.replace("-", "_") + "_" + digest
            if self.schema == "hybrid-v2":
                from .pdf_features import WIDTH
                self.pdf_threshold = float(doc["pdf_threshold"])
                if not 0 < self.pdf_threshold < 1:
                    raise ValueError("Invalid PDF threshold")
                self.pdf = Forest(doc["pdf"], WIDTH)
            self.pe = Forest(doc["pe"], 270+len(APIS), doc.get("pe_float32", False))
            from .content import TOKENS
            self.script = Forest(doc["script"], 101+len(TOKENS))
        elif self.schema == "PE-v1":
            self.id = "ml:PE_v1_" + digest
            self.pe = Forest(doc["trees"], 270+len(APIS))
            self.script = None
        else:
            raise ValueError("Unsupported model")

    def score(self, data):
        if data.startswith(b"MZ"):
            x = features(data)
            return None if x is None else self.pe.predict(x)
        if data.startswith(b"%PDF-") and self.pdf is not None:
            from .pdf_features import features as pdf_features
            return self.pdf.predict(pdf_features(data))
        if self.script is not None:
            from .content import identify
            _, x = identify(data)
            if x is not None:
                return self.script.predict(x)
        return None


class Forest:
    def __init__(self, trees, width, float32=False):
        self.float32 = float32
        self.trees = trees
        if not 1 <= len(self.trees) <= 256:
            raise ValueError("Unsupported forest")
        for tree in self.trees:
            if not tree:
                raise ValueError("Empty tree")
            for i, (f, t, l, r) in enumerate(tree):
                if not math.isfinite(t) or not (f == -1 and 0 <= t <= 1 or
                        0 <= f < width and i < l < len(tree) and i < r < len(tree)):
                    raise ValueError("Invalid tree node")

    def predict(self, x):
        # sklearn tree traversal compares float32 inputs against double cutoffs.
        if self.float32:
            x = array("f", x)
        total = 0
        for tree in self.trees:
            i = 0
            while True:
                f, t, l, r = tree[i]
                if f == -1:
                    total += t
                    break
                i = l if x[f] <= t else r
        return total / len(self.trees)
