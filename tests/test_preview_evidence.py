"""Regression tests for scoped evidence: it must never accept missing tests."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from scripts.preview_evidence import passed_tests, validate_slices, evaluate


class PreviewEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        suite = self.root / "crates/forma/tests"
        suite.mkdir(parents=True)
        (suite / "flow.rs").touch()
        self.entry = dict(id="PREVIEW-01", title="Example", limits="Mock only",
                          requirements=["FOR-06-001"], suite="flow", tests=["works"])
        self.approved = {"FOR-06-001"}

    def validate(self, entries):
        return validate_slices(entries, self.approved, self.root)

    def test_valid(self):
        self.assertEqual(self.validate([self.entry]), [self.entry])

    def test_unknown_requirements_and_missing_suite(self):
        for changed in ({"requirements": ["FOR-99-001"]}, {"suite": "missing"},
                        {"suite": "../flow"}, {"tests": []}, {"tests": ["a", "a"]}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.validate([self.entry | changed])

    def test_duplicate_slices(self):
        with self.assertRaises(ValueError):
            self.validate([self.entry, self.entry])

    def test_ignored_filtered_missing_and_failed_are_not_passed(self):
        for output, code in (("test works ... ignored", 0), ("running 0 tests", 0),
                             ("test other ... ok", 0), ("test works ... ok", 1)):
            with self.subTest(output=output):
                self.assertNotIn("works", passed_tests(output, code))
        self.assertEqual(passed_tests("test works ... ok\n", 0), {"works"})

    def test_suite_runs_once_and_missing_test_fails(self):
        calls = []

        def run(suite):
            calls.append(suite)
            return SimpleNamespace(stdout="test works ... ok\n", returncode=0)

        second = self.entry | {"id": "PREVIEW-02", "tests": ["not_run"]}
        self.assertEqual(evaluate([self.entry, second], run),
                         [(self.entry, set()), (second, {"not_run"})])
        self.assertEqual(calls, ["flow"])


if __name__ == "__main__":
    unittest.main()
