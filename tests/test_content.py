import json
from engine.content import identify
from engine.pe_model import Model


def test_route(tmp_path):
    leaf = [[[-1,0.8,-1,-1]]]
    path = tmp_path/"model.json"
    path.write_text(json.dumps({"schema":"hybrid-v1","pe":leaf,"script":leaf}))
    classifier = Model(path)
    for encoding in ("utf8","utf-16"):
        data = "function greet() { return 'hello'; }".encode(encoding)
        assert identify(data)[0] == "script_candidate"
        assert classifier.score(data) == 0.8
        assert classifier.score(b"%PDF-1.4"+data) is None
    assert classifier.score(b"MZ"+bytes(300)) is None
    assert classifier.score(b"\x00"*100) is None
