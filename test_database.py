import csv
import json
import sqlite3
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import Mock, patch

from database import Database, run_and_store
from evaluation import evaluate, import_labels
from reporting import export_report


def result(i, rules=(), status="ok", run="r"):
    return dict(run_id=run, sample_id=str(i), name=f"{i}.txt", sha256=f"{i:064X}",
                status=status, verdict=("hit" if rules else "no_hit") if status == "ok" else None,
                rule_ids=list(rules), error_code=None, elapsed_ms=1.25)


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.db = Database(self.base / "实验.sqlite")
        self.addCleanup(self.db.conn.close)
        self.meta = dict(code_version="v1", rules_version="1.0", config={"timeout": 5})
        self.db.start_run("r", **self.meta, rule_sources={"p": "public", "c": "custom"})

    def labels(self, *rows):
        path = self.base / "labels.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(["sha256", "label", "group_name", "split"])
            for i, label, group, split in rows:
                writer.writerow([f"{i:064x}", label, group, split])
        return import_labels(self.db, path)

    def test_history(self):
        self.db.start_run("second", **self.meta)
        self.db.save_row(result(10, ["p", "c", "p"]))
        self.db.save_row(result(11, ["c"]))
        self.db.save_row(result(10, ["c"], run="second"))
        with Database(self.base / "实验.sqlite") as reader:
            self.assertEqual(reader.list_runs()["total"], 2)
            self.assertEqual(reader.list_runs(page_size=1)["items"][0]["config"], {"timeout": 5})
            page = reader.query_results("r", verdict="hit", rule_id="p")
            self.assertEqual(page["total"], 1)
            self.assertEqual(page["items"][0]["rule_ids"], ["c", "p"])
            self.assertEqual(page["items"][0]["sha256"], f"{10:064x}")
            self.assertEqual(reader.query_results(rule_id="c")["total"], 3)
            page = reader.query_results("r", rule_id="c", page_size=1, page=2)
            self.assertEqual(page["items"][0]["sample_id"], "11")
            self.assertEqual(reader.query_results(rule_id="' OR 1=1 --")["total"], 0)
            with self.assertRaises(ValueError):
                reader.query_results(page=0)

    def test_invalid_rows(self):
        for changes in [dict(sha256="xx"), dict(status="error"), dict(verdict=None),
                        dict(verdict="hit"), dict(rule_ids=["p"]), dict(elapsed_ms=-1),
                        dict(run_id="unknown"), dict(status="unsafe")]:
            with self.subTest(changes=changes), self.assertRaises((ValueError, sqlite3.IntegrityError)):
                self.db.save_row({**result(1), **changes})
        self.assertEqual(self.db.query_results()["total"], 0)
        self.db.save_row(result(1))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.save_row(result(1, ["p"]))
        self.assertEqual(self.db.query_results(rule_id="p")["total"], 0)
        self.db.finish_run("r")
        with self.assertRaises(ValueError):
            self.db.save_row(result(2))

    def test_import_atomic(self):
        item = (1, "benign", "A", "test")
        self.assertEqual(self.labels(item, item), {"inserted": 1, "duplicates": 1})
        for invalid in [(1, "malicious", "A", "test"), (1, "benign", "B", "test"),
                        (3, "typo", "A", ""), (3, "benign", "", "typo")]:
            with self.assertRaises(ValueError):
                self.labels((2, "malicious", "A", "test"), invalid)
            self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM labels").fetchone()[0], 1)

    def test_evaluation(self):
        self.labels((1, "malicious", "A", ""), (2, "malicious", "A", ""),
                    (3, "benign", "B", ""), (4, "benign", "B", ""),
                    (5, "malicious", "A", "development"), (6, "benign", "B", ""))
        for row in [result(1, ["c"]), result(2), result(3, ["p", "c"]), result(4),
                    result(5, ["p"]), result(6, status="timeout"), result(7),
                    dict(result(8, status="error"), sha256=None), result(9, status="cancelled"),
                    dict(result(10, status="error"), entry_kind="directory", sha256=None),
                    dict(result(11, ["c"]), sha256=result(1)["sha256"])]:
            self.db.save_row(row)
        data = evaluate(self.db, "r")
        self.assertEqual(data["all"], dict(n=4, tp=1, fp=1, tn=1, fn=1, accuracy=.5,
                                           fpr=.5, fnr=.5, recall=.5))
        self.assertEqual(data["public"]["accuracy"], .25)
        self.assertEqual(data["public"]["fnr"], 1)
        self.assertIsNone(data["groups"][0]["all"]["fpr"])
        self.assertIsNone(data["groups"][1]["all"]["fnr"])
        stats = data["stats"]
        for key in ("error", "timeout", "cancelled", "directory_errors", "duplicates",
                    "development", "unlabeled"):
            self.assertEqual(stats[key], 1, key)
        self.assertEqual(stats["coverage"], .7)
        self.assertEqual(stats["total_ms"], 12.5)
        self.assertEqual(stats["mean_ms"], 1.25)

    def test_missing_sources_and_empty(self):
        self.db.start_run("empty", **self.meta)
        self.db.finish_run("empty", "cancelled")
        data = evaluate(self.db, "empty")
        self.assertIsNone(data["stats"]["coverage"])
        self.assertIsNone(data["all"]["accuracy"])
        self.assertIsNone(data["public"])
        self.labels((1, "benign", "", ""))
        self.db.save_row(result(1, ["unknown"]))
        self.assertIsNone(evaluate(self.db, "r")["public"])
        self.assertEqual(evaluate(self.db, "r")["stats"]["unknown_hits"], 1)

    def test_exports(self):
        with self.assertRaises(ValueError):
            export_report(self.db, "r", self.base)
        self.labels((1, "malicious", "=a<&", "test"))
        self.db.save_row(dict(result(1, ["p", "c"]), name="=1+1"))
        for i in range(2, 503):
            self.db.save_row(result(i))
        self.db.finish_run("r")
        paths = export_report(self.db, "r", self.base)

        def read(key):
            with open(paths[key], encoding="utf-8-sig", newline="") as file:
                return list(csv.DictReader(file))

        rows = read("files")
        self.assertEqual(len(rows), 502)
        self.assertEqual(rows[0]["name"], "'=1+1")
        self.assertEqual(json.loads(rows[0]["rule_ids"]), ["c", "p"])
        self.assertEqual(read("summary")[0]["all_fpr"], "")
        self.assertEqual(read("summary")[0]["public_tp"], "1")
        self.assertEqual(read("groups")[0]["group_name"], "'=a<&")
        self.assertIn("=a<&", "".join(ET.parse(paths["chart"]).getroot().itertext()))
        self.assertNotEqual(paths, export_report(self.db, "r", self.base))

    def test_adapter(self):
        from engine import Scanner, load_rules
        rules = self.base / "sample.yar"
        rules.write_text('rule Text { strings: $a="HELLO" condition: $a }')
        target = self.base / "无害文本.txt"
        target.write_text("HELLO")
        job = Scanner(load_rules(rules))
        rows = []
        run_and_store(self.db, job, target, code_version="dev", rules_version="txt",
                      on_result=rows.append, rule_sources={"r0:Text": "custom"})
        self.assertEqual(rows[0]["rule_ids"], ["r0:Text"])
        self.assertEqual(self.db.query_results(job.run_id)["total"], 1)
        self.assertEqual(self.db.run_info(job.run_id)["status"], "completed")
        job = Scanner(job.rules)
        job.cancel()
        run_and_store(self.db, job, target, code_version="dev", rules_version="txt")
        self.assertEqual(self.db.run_info(job.run_id)["status"], "cancelled")
        job = Scanner(job.rules)
        with patch("engine.targets", return_value=[(self.base, PermissionError())]):
            run_and_store(self.db, job, target, code_version="dev", rules_version="txt")
        self.assertEqual(evaluate(self.db, job.run_id)["stats"]["directory_errors"], 1)

    def test_failed_run(self):
        scanner = Mock(run_id="broken", timeout=1, max_bytes=2)
        scanner.run.side_effect = RuntimeError("interrupted")
        with self.assertRaises(RuntimeError):
            run_and_store(self.db, scanner, "input", code_version="dev", rules_version="v1")
        self.assertEqual(self.db.run_info("broken")["status"], "failed")
