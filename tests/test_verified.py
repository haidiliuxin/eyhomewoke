import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import Scanner, load_rules
from rule_manager import RuleError, RuleService, service


class Integrity(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.s = RuleService(state_dir=self.root / "independent" / "state")
        self.info = self.s.build_rule_pack("custom_only")
        self.file = self.info.path / "00000000.yar"
        self.manifest = self.info.path / "manifest.json"

    def rejected(self):
        for method in (self.s.get_package_info, self.s.verify_rule_pack, self.s.load_verified_rules):
            with self.subTest(method=method.__name__), self.assertRaises(RuleError):
                method()

    def test_lost_file_shifts_namespace(self):
        data = b"MZ WinVMX32 vmx32to64.exe VideoDriver"
        initial = self.s.load_verified_rules()
        self.assertEqual("r5", initial.match(data=data)[0].namespace)
        self.file.unlink()
        partial = load_rules(self.info.path)
        self.assertEqual(18, len(list(partial)))
        self.assertEqual("r4", partial.match(data=data)[0].namespace)
        self.rejected()

    def test_same_size_change(self):
        data = self.file.read_bytes()
        self.file.write_bytes(data.replace(b"127.26", b"128.26"))
        self.assertNotEqual(data, self.file.read_bytes())
        self.rejected()

    def test_unlisted_files(self):
        for name in ["extra.yArA", "dir/nested.yar"]:
            dest = self.info.path / name
            dest.parent.mkdir(exist_ok=True)
            dest.write_text("rule Extra {condition: false}")
            self.rejected()
            dest.unlink()

    def test_manifest_and_version(self):
        raw = self.manifest.read_bytes()
        for key, value in [("count", 18), ("profile", "public_only"), ("version", "1"*64),
                           ("namespace", "r90"), ("rule_id", "custom:Unrelated"),
                           ("engine_id", "r0:Unrelated"), ("sha256", "2"*64)]:
            doc = json.loads(raw)
            entry = doc["files"][0]
            target = doc if key in doc else entry if key in entry else entry["rules"][0]
            target[key] = value
            self.manifest.write_bytes(service._json(doc))
            with self.subTest(field=key):
                self.rejected()
        self.manifest.unlink()
        self.rejected()

    def test_state_version_and_ids(self):
        with self.assertRaises(RuleError):
            self.s.load_verified_rules("0"*64)
        state_file = self.info.path.parent / "state.json"
        state = json.loads(state_file.read_bytes())
        state["active"]["ids"].reverse()
        state_file.write_bytes(service._json(state))
        self.rejected()
        state["active"]["version"] = "../wrong"
        state_file.write_bytes(service._json(state))
        self.rejected()

    def test_memory_snapshot(self):
        original = service._snapshot

        def mutate_after_read(*args):
            data = original(*args)
            self.file.unlink()
            self.manifest.unlink()
            return data

        with patch.object(service, "_snapshot", side_effect=mutate_after_read):
            loaded = self.s.load_verified_pack(self.info.version)
        self.assertEqual(self.info.version, json.loads(loaded.manifest)["version"])
        self.assertEqual(19, len(list(loaded.rules)))
        target = self.root / "marker.txt"
        target.write_bytes(b"MZ WinVMX32 vmx32to64.exe VideoDriver")
        rows = []
        Scanner(loaded.rules).run(target, rows.append)
        self.assertEqual(["r5:Lab03_01"], rows[0]["rule_ids"])
        self.rejected()

    def test_state_directory_and_import_isolation(self):
        second = RuleService(self.root / "other")
        self.assertFalse(second.get_package_info().version)
        with self.assertRaises(RuleError):
            second.load_verified_rules()
        path = self.root / "local.yar"
        path.write_text('rule LocalMarker {strings: $a="isolated marker" condition: $a}')
        rid, = self.s.import_rules(path).added_rule_ids
        self.s.enable_rule(rid)
        self.assertEqual(self.info, self.s.verify_rule_pack())
        self.assertFalse(second.list_rules(origin="local"))
        for profile in ["public_only", "public_and_custom", "with_imports"]:
            info = self.s.build_rule_pack(profile)
            self.assertEqual(profile == "with_imports", rid in info.rule_ids)
            matches = self.s.load_verified_rules().match(data=b"isolated marker")
            self.assertEqual(["LocalMarker"] if profile == "with_imports" else [],
                             [m.rule for m in matches])

    def test_group_preview_and_disable(self):
        self.s.build_rule_pack("public_only")
        group = tuple("public:bart:LNKR_JS_" + s for s in "abcd")
        self.assertEqual(group, self.s.affected_rule_ids([group[0], group[2]]))
        self.s.disable_rule(group[0])
        self.assertTrue(set(group).isdisjoint(self.s.verify_rule_pack().rule_ids))
        self.assertTrue(all(not self.s.get_rule(k).enabled for k in group))
        self.s.enable_rule(group[-1])
        self.assertTrue(set(group).issubset(self.s.verify_rule_pack().rule_ids))

    def test_no_revalidation_on_repeated_query(self):
        self.s.list_rules()
        with patch.object(service, "_check", wraps=service._check) as check:
            self.s.get_statistics()
            self.s.get_rule("custom:Lab03_01")
            check.assert_not_called()
            self.s.verify_rule_pack()
            self.assertEqual(19, check.call_count)

    def test_state_version_points_to_wrong_directory(self):
        state_file = self.info.path.parent / "state.json"
        state = json.loads(state_file.read_bytes())
        state["active"]["version"] = "0" * 64
        self.info.path.rename(self.info.path.parent / ("0" * 64))
        state_file.write_bytes(service._json(state))
        self.rejected()

    def test_missing_and_changed_manifest_bytes(self):
        raw = self.manifest.read_bytes()
        self.manifest.write_bytes(raw + b" ")
        self.rejected()
        self.manifest.write_bytes(b"{")
        self.rejected()

    def test_cache_is_only_for_display(self):
        self.s.list_rules()
        self.file.write_bytes(b"rule Wrong {condition:true}")
        self.s.get_statistics()
        self.rejected()
