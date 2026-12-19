"""Regression tests for the offline requirement evidence validator."""
import json
import tempfile
import unittest
from pathlib import Path
from scripts.progress import load_requirements, validate_evidence, no_duplicate_keys, render
from contextlib import redirect_stdout
from io import StringIO


class TraceabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.rid = "FOR-01-001"
        self.requirements = {self.rid: "Example"}
        self.approved = {1}

    def spec(self, path, rid=None):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("### Requirement: Example\n" + (f"<!-- requirement-id: {rid} -->\n" if rid else "") + "Requirement SHALL work.\n")

    def validate(self, record):
        return validate_evidence({self.rid: record}, self.requirements, self.approved)

    def test_missing_id(self):
        self.spec("openspec/changes/a/specs/a/spec.md")
        with self.assertRaises(ValueError):
            load_requirements(self.root)

    def test_duplicate_id(self):
        self.spec("openspec/changes/a/specs/a/spec.md", self.rid)
        self.spec("openspec/specs/a/spec.md", self.rid)
        with self.assertRaises(ValueError):
            load_requirements(self.root)

    def test_archive_ignored(self):
        self.spec("openspec/changes/archive/a/specs/a/spec.md", self.rid)
        self.spec("openspec/specs/a/spec.md", self.rid)
        self.assertEqual(load_requirements(self.root), self.requirements)

    def test_unknown_id(self):
        with self.assertRaises(ValueError):
            validate_evidence({"FOR-01-999": {}}, self.requirements, self.approved)

    def test_draft_evidence_rejected(self):
        with self.assertRaises(ValueError):
            validate_evidence({self.rid: {"issue": 1}}, self.requirements, set())

    def test_incomplete_lifecycle(self):
        for record in ({"pr": 2}, {"issue": 1, "pr": 2, "ci_run": 3}, {"issue": 1, "release": "v1"}):
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.validate(record)

    def test_false_or_malformed_references(self):
        for record in ({"issue": True}, {"issue": "1"}, {"issue": 0}, {"issue": 1, "unknown": 2}):
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.validate(record)

    def test_complete_references_are_only_recorded(self):
        record = {"issue": 1, "pr": 2, "tests": ["acceptance::case"], "ci_run": 3, "revision": "a" * 40, "review": 4}
        self.assertEqual(self.validate(record), {self.rid: 3})
        self.spec("openspec/specs/a/spec.md", self.rid)
        docs = self.root / "docs"
        docs.mkdir()
        (docs / "capability-map.md").write_text("1. Example — Approved\n")
        (docs / "requirement-evidence.json").write_text(json.dumps({self.rid: record}))
        output = StringIO()
        with redirect_stdout(output):
            render(self.root)
        self.assertIn("Verification references recorded (not independently verified): 1", output.getvalue())
        self.assertIn("Independently verified requirements: not evaluated", output.getvalue())

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"issue":1,"issue":2}', object_pairs_hook=no_duplicate_keys)

    def test_invalid_revision_or_empty_tests(self):
        record = {"issue": 1, "pr": 2, "tests": ["case"], "ci_run": 3, "revision": "a" * 40, "review": 4}
        for patch in ({"revision": "fake"}, {"tests": []}, {"tests": [" "]}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.validate(record | patch)


if __name__ == "__main__":
    unittest.main()
