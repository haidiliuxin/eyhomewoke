"""Content routing and bounded lexical features; never execute extracted text."""
import math
import re
from collections import Counter

TOKENS = ("function ", "var ", "const ", "let ", "eval(", "fromcharcode", "unescape(",
          "document.", "window.", "activexobject", "wscript", "createobject", "shell.",
          "powershell", "cmd.exe", "http:", "https:", "base64", "download", "invoke-",
          "get-", "set-", "import ", "def ", "require(", "echo ", "sub ", "end if",
          "chmod", "curl ", "wget ", "exec(", "export ", "return ", "class ", "try{")
MARKERS = re.compile(r"(?im)(?:^\s*(?:#!|@?echo\b|def |import |from \w+ import |function |sub |dim |param\s*\(|(?:var|const|let)\s+\w+\s*=)|<\?php|<script\b|\b(?:powershell|wscript|createobject|invoke-expression|document|window|require|eval|function)\s*[.(]|\$\w+\s*=|=>\s*\{|\bend (?:sub|function)\b)")


def identify(data):
    if data.startswith(b'MZ'):
        return 'pe_candidate', None
    for sig, name in [(b'%PDF-', 'pdf'), (b'PK\x03\x04','zip_container'),
                      (b'\xd0\xcf\x11\xe0','ole'), (b'\x7fELF','elf'),
                      (b'\x1f\x8b','gzip'), (b'Rar!', 'rar'), (b'{\\rtf','rtf')]:
        if data.startswith(sig):
            return name, None
    buf = data[:131072]
    if len(buf) < 16:
        return 'short', None
    if buf.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = buf.decode('utf-16', 'replace')
    elif buf[1::2].count(0) > len(buf)*0.3:
        text = buf.decode('utf-16le', 'replace')
    else:
        text = buf.decode('utf-8-sig','replace')
    if sum(c.isprintable() or c in '\r\n\t' for c in text) < len(text)*0.9 or text.count('\ufffd') > 0.1*len(text):
        return 'binary', None
    text = text.lower()
    if not MARKERS.search(text):
        return 'text', None
    n = len(text)
    counts = Counter(text)
    entropy = -sum(v/n*math.log2(v/n) for v in counts.values())
    x = [math.log2(n), entropy, math.log2(1+max(map(len,text.splitlines()),default=0)),
         sum(c.isdigit() for c in text)/n, sum(c.isalpha() for c in text)/n,
         sum(c.isspace() for c in text)/n,
         *[counts[chr(i)]/n for i in range(32,127)],
         *[math.log2(1+text.count(t)) for t in TOKENS]]
    return 'script_candidate', x
