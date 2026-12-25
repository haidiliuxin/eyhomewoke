import csv
from types import SimpleNamespace

import yara
from engine import Scanner
from database import Database, run_and_store
from evaluation import evaluate
from reporting import export_report
from ui.real_backend import file_result_from_row


def test_evidence_roundtrip(tmp_path):
    folder = tmp_path / "fixtures"
    folder.mkdir()
    for text in ("both", "model", "yara", "neither", "unsupported"):
        (folder / text).write_text(text)
    rules = yara.compile(source='rule demo { strings: $a="both" $b="yara" condition: any of them }')
    job = Scanner(rules)
    job.model = SimpleNamespace(id="ml:test", score=lambda b: {
        b"both":.8,b"model":.5,b"yara":.2,b"neither":0}.get(b))
    path = tmp_path / "history.sqlite"
    with Database(path) as db:
        run_and_store(db, job, folder, code_version="test", rules_version="test",
                      rule_sources={"default:demo":"public"})
    with Database(path) as db:
        rows = list(db.iter_results(job.run_id))
        for row in rows:
            item = file_result_from_row(row)
            assert item.ml_score == row["ml_score"]
            label = "malicious" if row["name"] in ("both","model") else "benign"
            db.conn.execute("INSERT INTO labels VALUES (?,?,?,?)",
                            (row["sha256"], label, "demo", "test"))
        result = evaluate(db, job.run_id)
        assert result["public"]["n"] == 5
        assert result["stats"]["unknown_hits"] == 0
        assert result["stats"]["ml_unsupported"] == 1
        assert result["paired"]["model"]["accuracy"] == 1
        assert result["paired"]["yara"]["fn"] == 1
        assert result["paired"]["combined"]["fp"] == 1
        paths = export_report(db, job.run_id, tmp_path)
        with open(paths["summary"], encoding="utf-8-sig") as stream:
            assert next(csv.DictReader(stream))["paired_model_n"] == "4"
        with open(paths["files"], encoding="utf-8-sig") as stream:
            assert {r["evidence"] for r in csv.DictReader(stream)} == {"both","model","yara","none"}
