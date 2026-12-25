from pathlib import Path
import pytest
import yara
from engine import Scanner
from engine.pe_model import Model, features
from train_pe import dataset, export


def fake(i):
    b = bytearray(512)
    b[:2] = b"MZ"
    b[60] = 64
    b[64:66] = b"PE"
    b[70] = 1
    b[84] = 96
    b[88:90] = bytes([11,1])
    b[200:204] = (256).to_bytes(4,"little")
    b[204:208] = (256).to_bytes(4,"little")
    b[256:] = bytes([i])*256
    return bytes(b)


def test_forest(tmp_path):
    ensemble = pytest.importorskip("sklearn.ensemble")
    forest = ensemble.ExtraTreesClassifier(n_estimators=8, random_state=0)
    forest.fit([features(fake(i)) for i in range(4)], [0,0,1,1])
    path = tmp_path/"trees.json"
    export(forest, path)
    job = Scanner(yara.compile(source="rule none_ { condition: false }"))
    job.model = Model(path)
    assert job.model.score(b"hello") is None
    for i in range(4):
        target = tmp_path/"same_name"
        target.write_bytes(fake(i))
        rows = []
        job.run(target, rows.append)
        assert rows[0]["pe_score"] == pytest.approx(forest.predict_proba([features(fake(i))])[0,1])
        assert rows[0]["verdict"] == ("hit" if i >= 2 else "no_hit")


def test_leakage(tmp_path):
    (tmp_path/"a").write_bytes(fake(1))
    path = tmp_path/"list.csv"
    for group, error in [("x","leakage"),("y","Duplicate")]:
        path.write_text("path,label,split,group\na,1,train,x\na,1,test,"+group)
        with pytest.raises(ValueError, match=error):
            dataset(path)


def test_pe_float32_compatibility():
    from engine.pe_model import Forest
    nodes = [[[0, 1.0, 1, 2], [-1, 0, -1, -1], [-1, 1, -1, -1]]]
    assert Forest(nodes, 1).predict([1.00000001]) == 1
    assert Forest(nodes, 1, float32=True).predict([1.00000001]) == 0


def test_published_model():
    base = Path(__file__).resolve().parents[1] / "models"
    model = Model(base / "hybrid-pdf-pilot.json")
    assert 0 <= model.score(fake(1)) <= 1
    assert model.pdf is not None and model.script is not None
