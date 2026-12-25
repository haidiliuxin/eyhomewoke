from pathlib import Path
import yara


def test_context_requires_independent_evidence():
    path = Path(__file__).resolve().parents[1] / "experimental" / "ransom_context.yar"
    rules = yara.compile(source=path.read_text(encoding="ascii"), includes=False, error_on_warning=True)
    prefix = b"MZ".ljust(60,b"\0") + (64).to_bytes(4,"little") + b"PE\0\0".ljust(256,b"\0")
    words = ["Decrypt your files", "Bitcoin", "BCryptEncrypt"]
    for encoding in ("ascii", "utf-16le"):
        content = " ".join(words[:2]).encode(encoding) + b"\0BCryptEncrypt\0"
        assert rules.match(data=prefix + content)
        assert not rules.match(data=content)
    for i in range(3):
        fragment = " ".join(words[:i]+words[i+1:]).encode()
        assert not rules.match(data=prefix + fragment)
