"""只使用自建文本、内存字节与运行测试的 Python 解释器。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from engine import Scanner
from rule_manager import RuleError, RuleService


class Benign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.service = RuleService(cls.root / "library")
        cls.info = cls.service.build_rule_pack()
        cls.pack = cls.service.load_verified_pack(cls.info.version)

    def scan(self, path):
        rows = []
        Scanner(self.pack.rules).run(path, rows.append)
        self.assertEqual(1, len(rows))
        self.assertEqual("ok", rows[0]["status"])
        return self.pack.annotate_result(rows[0])

    def test_empty_text_and_scripts(self):
        examples = {
            "empty": b"",
            "notes.txt": "普通课程笔记，今天整理实验记录。".encode(),
            "hello.ps1": b"Get-Date | Select-Object Year, Month, Day\nWrite-Output 'report'",
            "hello.js": b"const total = [1,2,3].reduce((a,b)=>a+b,0); console.log(total);",
            "hello.vbs": b'Dim name\nname = "class"\nWScript.Echo name',
            "normal.pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF",
            "normal.rtf": br"{\rtf1\ansi Hello World}",
        }
        for name, data in examples.items():
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(data)
                self.assertEqual("no_hit", self.scan(path)["verdict"])

    def test_current_interpreter_binary(self):
        # 只读取当前测试环境已在使用的解释器，不运行新进程。
        row = self.scan(Path(sys.executable).resolve())
        self.assertEqual("no_hit", row["verdict"], row["rule_ids"])

    def test_common_apis_and_generic_strings(self):
        for data, size in [
            (b"MZ Sleep CreateProcessA WS2_32.dll CreateMutexA OpenMutexA", 160000),
            (b"MZ CreateFileMappingA MapViewOfFile kernel32.dll", 16000),
            (b"MZ UPX0 UPX1 WININET.dll", 3200),
            (b"MZ kernel32.dll GetAsyncKeyState WriteFile VideoDriver", 4700),
            (b"MZ THEBAT.EXE OUTLOOK.EXE MSIMN.EXE installer", 512),
            (b"MZ www.malwareanalysisbook.com/ad.html CoCreateInstance", 512),
            (b"MZ MalService HGL345 InternetOpenUrlA", 512),
            (b"MZ " + "WinIo.dll winio32.sys".encode("utf-16le"), 41771008),
            (b"MZ " + ".sqlite3 .backup .onetoc2".encode("utf-16le"), 3514368),
        ]:
            with self.subTest(size=size, marker=data[:12]):
                self.assertFalse(self.pack.rules.match(data=data.ljust(size, b"\0")))

    def test_inclusive_size_boundaries(self):
        for rid, low, high, marker in [
            ("Lab01_02", 2500, 4000, b"UPX0 UPX1 WININET.dll http://w"),
            ("Lab2_yhzll", 2200000, 2900000, b"<How to buy girlfriend> Girlfriend.txt"),
        ]:
            for n in (low-1, low, high, high+1):
                with self.subTest(rule=rid, size=n):
                    data = (b"MZ " + marker).ljust(n, b"\0")
                    result = self.pack.rules.match(data=data)
                    self.assertEqual([rid] if low <= n <= high else [], [m.rule for m in result])
                    self.assertFalse(self.pack.rules.match(data=b"XX"+data[2:]))

    def test_attribution_and_namespace(self):
        path = self.root / "markers.txt"
        # 非文档，仅放置两个不完整的检测标记。
        path.write_bytes(b"%PDF-1.4\n<</F (\\\\")
        result = self.scan(path)
        hit, = result["rule_hits"]
        self.assertEqual("public:sb:SUSP_Bad_PDF", hit["rule_id"])
        self.assertEqual("DRL-1.1", hit["license"])
        self.assertIn("Markus Neis", hit["author"])
        self.assertEqual(result["rule_ids"], [hit["engine_id"]])
        self.assertEqual(self.info.version, result["package_version"])
        with self.assertRaises(RuleError):
            self.pack.annotate_result({"rule_ids": ["r0:wrong"]})

    def test_notice_integrity(self):
        f = self.info.path / "sb.txt"
        raw = f.read_bytes()
        try:
            f.write_bytes(b"changed")
            with self.assertRaises(RuleError):
                self.service.load_verified_pack()
        finally:
            f.write_bytes(raw)
        self.assertEqual(self.info, self.service.verify_rule_pack())

    def test_contributors_available_for_all_drl_rules(self):
        manifest = json.loads(self.pack.manifest)
        entries = [e for e in manifest["files"] if e["license"] == "DRL-1.1"]
        self.assertTrue(entries)
        for e in entries:
            self.assertTrue(e["url"])
            self.assertTrue(all(r["author"] for r in e["rules"]))
