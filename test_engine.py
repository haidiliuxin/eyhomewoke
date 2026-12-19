import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from engine import Scanner, load_rules


class EngineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        rules = base / "demo.yar"
        rules.write_text('rule Demo { strings: $a="DEMO" condition: $a }')
        self.rules = load_rules(rules)
        self.root = base / "目录"
        self.root.mkdir()
        (self.root / "a").write_bytes(b"DEMO")
        (self.root / "sub").mkdir()
        (self.root / "sub/b").write_bytes(b"x")

    def test_recursive(self):
        rows = []
        progress = []
        Scanner(self.rules).run(self.root, rows.append, lambda n, _: progress.append(n))
        self.assertEqual(progress, [1, 2])
        self.assertEqual([r["verdict"] for r in rows], ["hit", "no_hit"])

    def test_limit(self):
        rows = []
        Scanner(self.rules, max_bytes=2).run(self.root, rows.append)
        self.assertEqual([r["status"] for r in rows], ["error", "ok"])

    def test_cancel(self):
        scanner = Scanner(self.rules)
        summary = scanner.run(self.root, lambda _: scanner.cancel())
        self.assertEqual(summary["processed"], 1)
        self.assertTrue(summary["cancelled"])

    def test_timeout(self):
        rules = Mock()
        rules.match.side_effect = TimeoutError
        rows = []
        Scanner(rules).run(self.root / "a", rows.append)
        self.assertEqual(rows[0]["status"], "timeout")
