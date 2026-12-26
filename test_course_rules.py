import unittest

import yara

from course_rules import SOURCE


class CapabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = yara.compile(source=SOURCE.read_text(encoding="utf-8-sig"),
                                 includes=False, error_on_warning=True)

    def test_pdf_context(self):
        data = b"%PDF-1.7 /OpenAction /JavaScript /JS unescape("
        hits = self.rules.match(data=data)
        self.assertIn("Course_PDF_AutomaticScript", [m.rule for m in hits])
        for token in (b"%PDF", b"/OpenAction", b"/JavaScript", b"/JS", b"unescape("):
            self.assertFalse(self.rules.match(data=data.replace(token, b"")))

    def test_plain_documentation(self):
        self.assertFalse(self.rules.match(data=b"WriteProcessMemory CreateRemoteThread"))


class ExerciseTests(unittest.TestCase):
    def test_exercise_pack(self):
        rules = yara.compile(source=SOURCE.with_name("exercises.yar").read_text(encoding="ascii"),
                             includes=False, error_on_warning=True)
        self.assertFalse(rules.match(data=b"InternetGetConnectedState Success Connection"))
        self.assertFalse(rules.match(data=bytes(range(256)) * 4))
        self.assertFalse(rules.match(data=bytes(1024)))
