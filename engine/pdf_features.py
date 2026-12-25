"""Bounded PDF lexical analysis; no rendering, parsing streams or resolving links."""
import math
import re
from collections import Counter

NAMES = b"JS JavaScript OpenAction AA Launch URI GoToR SubmitForm ImportData EmbeddedFile Filespec RichMedia XFA AcroForm Encrypt ObjStm XRef FlateDecode ASCIIHexDecode ASCII85Decode JBIG2Decode DCTDecode LZWDecode Page Pages Font Image Annot Link Widget Metadata Catalog Action Contents Resources".lower().split()
TOKENS = [b" obj", b"endobj", b"stream", b"endstream", b"xref", b"trailer", b"startxref",
          b"%%eof", b"http:", b"https:", b"mailto:", b"/url", b"data:", b"/filter"]
WIDTH = len(NAMES) + len(TOKENS) + 9


def features(data):
    if not data.startswith(b"%PDF-"):
        return None
    buf = data if len(data) <= 2097152 else data[:1048576]+b"\n"+data[-1048576:]
    sample = buf[:65536]
    probs = (v/len(sample) for v in Counter(sample).values())
    entropy = -sum(p*math.log2(p) for p in probs)
    lower = buf.lower()
    names = Counter()
    escaped = 0
    for m in re.finditer(rb"/([a-z0-9#]{1,64})", lower):
        token = m[1]
        if b"#" in token:
            escaped += 1
            token = re.sub(rb"#([0-9a-f]{2})",lambda x: bytes([int(x[1],16)]),token).lower()
        if token in NAMES:
            names[token] += 1
    end = data.rfind(b"%%EOF", max(0,len(data)-65536))
    return [math.log2(len(data)), entropy, sum(32<=b<127 for b in sample)/len(sample),
            lower.count(b"/")/len(lower), lower.count(b"%")/len(lower),
            math.log1p(escaped), int(end<0), math.log1p(len(data)-end-5) if end>=0 else 0,
            math.log1p(abs(lower.count(b" obj")-lower.count(b"endobj"))),
            *[math.log1p(names[k]) for k in NAMES],
            *[math.log1p(lower.count(k)) for k in TOKENS]]
