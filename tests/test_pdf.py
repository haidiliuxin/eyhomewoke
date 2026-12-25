import json
import pytest
import yara
from engine import Scanner
from engine.pdf_features import features, WIDTH
from engine.pe_model import Model


def test_pdf_structure():
    assert features(b"hello") is None
    plain = features(b"%PDF-1.4\n/Page /JS /OpenAction\n%%EOF")
    escaped = features(b"%PDF-1.4\n/Page /J#53 /OpenAction\n%%EOF")
    assert len(plain) == WIDTH
    assert plain[9:] == escaped[9:]
    assert features(b"%PDF-")[6] == 1


def test_hybrid_compatibility(tmp_path):
    leaf = [[[-1,0.6,-1,-1]]]
    path = tmp_path/"model.json"
    obj = {"schema":"hybrid-v1", "pe":leaf, "script":leaf}
    path.write_text(json.dumps(obj))
    pdf = tmp_path/"unknown.dat"
    pdf.write_bytes(b"%PDF-1.4\n%%EOF")
    assert Model(path).score(pdf.read_bytes()) is None
    job = Scanner(yara.compile(source="rule never { condition: false }"))
    for threshold,verdict in ((0.7,"no_hit"),(0.5,"hit")):
        obj.update(schema="hybrid-v2",pdf=leaf,pdf_threshold=threshold)
        path.write_text(json.dumps(obj))
        job.model = Model(path)
        rows = []
        job.run(pdf, rows.append)
        assert rows[0]["verdict"] == verdict
        assert rows[0]["ml_score"] == 0.6
    obj["pdf_threshold"] = 0
    path.write_text(json.dumps(obj))
    with pytest.raises(ValueError):
        Model(path)
