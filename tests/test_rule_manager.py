import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yara
from engine import Scanner, load_rules
from rule_manager import RuleError, RuleService, service

DEMO = 'rule Alpha { strings: $a="B-DEMO" condition: $a }'
SIGMA = """title: Demo rule
id: e6df5392-52f9-40b2-aa36-377edf75ce04
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image: demonstration
    condition: selection
"""


def manifest(info):
    return json.loads((info.path / "manifest.json").read_bytes())


def mapping(info):
    return {r["engine_id"]: (r["rule_id"], f["origin"])
            for f in manifest(info)["files"] for r in f["rules"]}


class Isolated(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.s = RuleService()


class Management(Isolated):
    def setUp(self):
        super().setUp()
        meta = self.root / "rules/metadata"
        meta.mkdir(parents=True)
        for name in ["public", "custom", "sigma"]:
            (meta / (name + ".csv")).write_text("rule_id\n")
        self.enter_patch = patch.object(service, "_ROOT", self.root)
        self.enter_patch.start()
        self.addCleanup(self.enter_patch.stop)

    def add(self, text=DEMO, name="规则.yar"):
        p = self.root / name
        p.write_text(text, encoding="utf-8")
        return self.s.import_rules(p)

    def activate(self):
        self.add()
        self.s.enable_rule("local:Alpha")
        return self.s.build_rule_pack("with_imports")

    def test_empty_and_bad_profile(self):
        self.assertEqual([], self.s.list_rules())
        for profile in ("public_only", "../x", "custom_only"):
            with self.assertRaises(RuleError):
                self.s.build_rule_pack(profile)
        self.assertIsNone(self.s.get_package_info().path)

    def test_import_duplicate_atomic(self):
        self.assertEqual(("local:Alpha",), self.add().added_rule_ids)
        self.assertFalse(self.s.get_rule("local:Alpha").enabled)
        result = self.add(DEMO + " rule Other {condition:true}", "another.yara")
        self.assertEqual(("local:Alpha",), result.duplicate_rule_ids)
        self.assertFalse(result.added_rule_ids)
        self.assertEqual(1, self.s.get_statistics()["yara"])

    def test_meta_id_conflict(self):
        first = 'rule One {meta: id="unique" condition:true}'
        second = first.replace("One", "Two")
        self.assertTrue(self.add(first + second).compile_errors)
        self.assertTrue(self.add(first).added_rule_ids)
        self.assertEqual(("local:One",), self.add(second).duplicate_rule_ids)

    def test_invalid_source_line_and_preservation(self):
        old = self.activate()
        result = self.add("rule Bad {\ncondition: missing\n}")
        self.assertIn("line 2", result.compile_errors[0].message)
        for text in ('include "other.yar"\n' + DEMO, 'import "absent"\n' + DEMO,
                     "private rule Only {condition:true}", DEMO + "\x00", DEMO + DEMO):
            self.assertTrue(self.add(text).compile_errors)
        self.assertEqual(old, RuleService().get_package_info())
        self.assertEqual(1, len(self.s.list_rules()))

    def test_paths(self):
        for path in ("foo.py", "../demo.yar", "no.yara", "X.yar:other.yar"):
            self.assertTrue(self.s.import_rules(path).compile_errors)
        self.assertTrue(self.add("A" * (1024 * 1024 + 1)).compile_errors)
        self.assertEqual([], self.s.list_rules())

    def test_store_link(self):
        target = self.root / "external"
        target.mkdir()
        try:
            (self.root / ".rule-data").symlink_to(target, target_is_directory=True)
        except OSError:
            # Windows 通常无创建符号链接权限，使用相同的路径解析检查。
            with self.assertRaises(RuleError):
                service._safe(self.root, "../external")
            return
        self.assertTrue(self.add().compile_errors)
        self.assertFalse(list(target.iterdir()))

    def test_toggle_and_persistence(self):
        old = self.activate()
        self.s.disable_rule("local:Alpha")
        self.assertFalse(RuleService().get_rule("local:Alpha").enabled)
        self.assertIsNone(self.s.get_package_info().path)
        self.s.enable_rule("local:Alpha")
        self.assertEqual(old, RuleService().get_rule_pack_info())

    def test_batch_atomic(self):
        self.activate()
        self.add("rule Bravo {condition:true}")
        with self.assertRaises(RuleError):
            self.s.set_rules_enabled(["local:Alpha", "invalid"], False)
        self.assertTrue(self.s.get_rule("local:Alpha").enabled)
        ids = ["local:Alpha", "local:Bravo"]
        self.s.set_rules_enabled(ids, True)
        self.assertCountEqual(ids, self.s.get_package_info().rule_ids)
        self.s.set_rules_enabled(ids, False)
        self.assertEqual(0, self.s.get_statistics()["enabled"])

    def test_private_global_dependencies_and_groups(self):
        self.activate()
        result = self.add(r'''
            // rule Comment { condition: false }
            private global rule Gate {condition: filesize > 1}
            private rule Helper { strings: $a=/B[{}]B/ condition: $a }
            rule Part { condition: Helper }
            rule More { condition: Part }
        ''')
        self.assertEqual(("local:Part", "local:More"), result.added_rule_ids)
        self.s.enable_rule("local:More")
        self.assertEqual(result.added_rule_ids, self.s.get_rule("local:Part").group_ids)
        info = self.s.get_package_info()
        self.assertCountEqual(["Part", "More"], [m.rule for m in load_rules(info.path).match(data=b"B{B")])
        self.s.disable_rule("local:Part")
        self.assertFalse(self.s.get_rule("local:More").enabled)
        self.assertEqual([], load_rules(self.s.get_package_info().path).match(data=b"B{B"))

    def test_sigma(self):
        old = self.activate()
        rid, = self.add(SIGMA, "a.yml").added_rule_ids
        self.assertEqual((rid,), self.add(SIGMA.replace("Demo", "Other"), "b.yaml").duplicate_rule_ids)
        self.assertEqual("process_creation", self.s.list_rules(kind="sigma")[0].category)
        self.assertEqual(1, self.s.get_statistics()["yara"])
        self.assertEqual(1, self.s.get_statistics()["sigma"])
        with self.assertRaises(RuleError):
            self.s.enable_rule(rid)
        for text in ("title: [", "title: Test", SIGMA + "title: extra",
                     SIGMA.replace("condition:", "invalid:"), "!!python/object:None {}"):
            self.assertTrue(self.add(text, "b.yml").compile_errors)
        self.assertEqual(old, self.s.get_package_info())

    def test_rollback_engine_and_write_failure(self):
        old = self.activate()
        self.add("rule Another {condition:true}")
        for function, exc in [("rule_manager.service.load_rules", yara.Error("test")),
                              ("rule_manager.service.os.replace", OSError("test"))]:
            with patch(function, side_effect=exc), self.assertRaises((RuleError, OSError)):
                self.s.enable_rule("local:Another")
            self.assertEqual(old, RuleService().get_package_info())
            self.assertFalse(self.s.get_rule("local:Another").enabled)
            self.assertTrue(load_rules(old.path).match(data=b"B-DEMO"))

    def test_pack_tamper(self):
        info = self.activate()
        (info.path / "extra.yara").write_text(DEMO)
        with self.assertRaises(RuleError):
            self.s.build_rule_pack("with_imports")

    def test_compile_error_in_catalog(self):
        bad = self.root / "rules/custom"
        bad.mkdir()
        (bad / "bad.yar").write_text("rule Bad { condition: missing }")
        (self.root / "rules/metadata/custom.csv").write_text(
            "rule_id,name,source,category,file,enabled,sha256\ncustom:Bad,Bad,B,C,custom/bad.yar,1,x\n")
        self.assertEqual("custom:Bad", self.s.validate_rules()[0].rule_id)
        self.assertTrue(self.s.get_rule("custom:Bad").compile_errors)
        with self.assertRaisesRegex(RuleError, "bad.yar"):
            self.s.build_rule_pack()


class Distribution(Isolated):
    def setUp(self):
        super().setUp()
        p = patch.object(service, "_store", return_value=self.root / "store")
        p.start()
        self.addCleanup(p.stop)

    def test_inventory(self):
        self.assertEqual([], self.s.validate_rules())
        self.assertEqual(204, len(self.s.list_rules(kind="sigma", source="SigmaHQ/sigma")))
        self.assertEqual(4, len(self.s.list_rules(category="Lab7", enabled=True)))
        self.assertEqual(3, len(self.s.list_rules(origin="public", enabled=False)))
        self.assertEqual("MIT", self.s.get_source("public:bart:LNKR_JS_a")["license"])
        for name in ("public", "custom", "sigma"):
            base = service._ROOT / "rules"
            with (base / "metadata" / (name + ".csv")).open(encoding="utf-8-sig") as f:
                indexed = {r["file"] for r in csv.DictReader(f)}
            self.assertEqual(indexed, {p.relative_to(base).as_posix() for p in (base/name).iterdir()})

    def test_profiles_and_reproducibility(self):
        versions = set()
        for profile, count in [("public_only", 547), ("public_and_custom", 566), ("custom_only", 19)]:
            info = self.s.build_rule_pack(profile)
            versions.add(info.version)
            doc = manifest(info)
            self.assertEqual(count, doc["count"])
            self.assertEqual(count, len(mapping(info)))
            self.assertEqual(count, len(list(load_rules(info.path))))
            self.assertEqual(count, len(info.rule_ids))
            self.assertTrue(all(not rid.startswith("sigma:") for rid in info.rule_ids))
            self.assertEqual(info.version, doc.pop("version"))
            self.assertEqual(info.version, hashlib.sha256(service._json(doc)).hexdigest())
            for entry in doc["files"]:
                self.assertEqual(entry["sha256"], hashlib.sha256((info.path/entry["file"]).read_bytes()).hexdigest())
            self.assertEqual(info, self.s.build_rule_pack(profile))
        self.assertEqual(3, len(versions))

    def test_scanner_mapping_across_versions(self):
        target = self.root / "text.dat"
        target.write_bytes(b"MZ WinVMX32 vmx32to64.exe VideoDriver "
                           b"AMZN_SEARCH BANNER_LOAD CB_FSI_ANSWER CB_FSI_BLIND_NO_URL CB_FSI_BREAK")
        pub = ("public:bart:LNKR_JS_a", "public")
        custom = ("custom:Lab03_01", "custom")
        engine_ids = []
        for profile, expected in [("public_only", [pub]), ("public_and_custom", [pub, custom])]:
            info = self.s.build_rule_pack(profile)
            rows = []
            Scanner(load_rules(info.path)).run(target, rows.append)
            self.assertEqual("hit", rows[0]["verdict"])
            lookup = mapping(info)
            self.assertCountEqual(expected, [lookup[i] for i in rows[0]["rule_ids"]])
            engine_ids.append(next(i for i in rows[0]["rule_ids"] if lookup[i] == pub))
        self.assertNotEqual(*engine_ids)
        self.s.disable_rule(pub[0])
        self.assertEqual(["Lab03_01"], [m.rule for m in load_rules(self.s.get_package_info().path)
                                        .match(data=target.read_bytes())])

    def test_course_pairs(self):
        # 不构造可执行结构，只用前缀、文本、短特征和零填充。
        fixtures = {
            "Lab2_WannaCrypt0r": (3514368, "WanaCrypt0r .backup".encode("utf-16le")),
            "Lab2_hrtg": (41771008, "WinIo.dll winio32.sys BeiGuo".encode("utf-16le")),
            "Lab2_BUG32": (3192320, b"wscript.exe Winlogon\\Shell runner.vbs jaq.vbs"),
            "Lab2_yhzll": (2527232, b"<How to buy girlfriend> <Check Payment>"),
            "Lab2_BossDaMajor": (2014208, b"mrsmajorlauncher.vbs mrsmjrgui.exe www.pcfreetime.com"),
            "Lab01_01_DLL": (160000, b"127.26.152.13 CreateProcessA WS2_32.dll hello"),
            "Lab01_01_EXE": (16000, b"kerne132.dll Lab01-01.dll WARNING_THIS_WILL_DESTROY_YOUR_MACHINE"),
            "Lab01_02": (3200, b"UPX0 UPX1 WININET.dll http://w"),
            "Lab01_03": (4700, b"KERNEL32.dll" + bytes.fromhex("bbd0014000bf00104000be0040400053")),
            "Lab01_04": (36000, b"sfc_os.dll http://www.practicalmalwareanalysis.com/updater.exe"),
            "Lab03_01": (0, b"WinVMX32 vmx32to64.exe VideoDriver"),
            "Lab07_01": (0, b"MalService HGL345 www.malwareanalysisbook.com InternetOpenUrlA"),
            "Lab07_02": (0, b"www.malwareanalysisbook.com/ad.html CoCreateInstance SysAllocString"),
            "Lab07_03_DLL": (0, b"SADFHUHF 127.26.152.13 CreateProcessA hello"),
            "Lab07_03_EXE": (0, b"WARNING_THIS_WILL_DESTROY_YOUR_MACHINE Lab07-03.dll CreateFileMappingA MapViewOfFile"),
            "Lab11_01": (0, b"TGAD msgina32.dll msutil32.sys Wlx"),
            "Lab11_02": (0, b"THEBAT.EXE OUTLOOK.EXE MSIMN.EXE AppInit_DLLs installer"),
            "Lab11_03_DLL": (0, b"zzz69806582 kernel64x.dll GetAsyncKeyState WriteFile"),
            "Lab11_03_EXE": (0, b"inet_epar32.dll cisvc.exe CreateFileMappingA MapViewOfFile"),
        }
        rules = load_rules(self.s.build_rule_pack("custom_only").path)
        self.assertCountEqual(fixtures, [r.identifier for r in rules])
        for name, (length, data) in fixtures.items():
            with self.subTest(name=name):
                self.assertEqual([name], [m.rule for m in rules.match(data=(b"MZ"+data).ljust(length, b"\0"))])
                self.assertEqual([], rules.match(data=(b"MZ"+data[:7]).ljust(length, b"\0")))
