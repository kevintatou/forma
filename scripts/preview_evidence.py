"""Run named native preview tests and report scoped evidence, not full requirements."""
import json
import re
import subprocess
import sys
from pathlib import Path

if __package__:
    from .progress import load_requirements, no_duplicate_keys
else:
    from progress import load_requirements, no_duplicate_keys

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"id", "title", "requirements", "suite", "tests", "limits"}


def validate_slices(records, approved, root):
    if not isinstance(records, list) or not records:
        raise ValueError("Expected a nonempty preview evidence list")
    ids = set()
    for entry in records:
        if not isinstance(entry, dict) or set(entry) != FIELDS:
            raise ValueError("Invalid preview evidence fields")
        sid = entry["id"]
        if not isinstance(sid, str) or not re.fullmatch(r"PREVIEW-\d{2}", sid) or sid in ids:
            raise ValueError(f"Invalid or duplicate preview slice: {sid}")
        ids.add(sid)
        for key in ("title", "limits"):
            if not isinstance(entry[key], str) or not entry[key].strip() or "\n" in entry[key] or "|" in entry[key]:
                raise ValueError(f"Invalid {key}: {sid}")
        for key in ("requirements", "tests"):
            values = entry[key]
            if not isinstance(values, list) or not values or any(not isinstance(v, str) for v in values) or len(set(values)) != len(values):
                raise ValueError(f"Invalid {key}: {sid}")
        if not set(entry["requirements"]) <= approved:
            raise ValueError(f"Unknown or unapproved requirement: {sid}")
        suite = entry["suite"]
        if not isinstance(suite, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", suite):
            raise ValueError(f"Invalid Rust test suite: {sid}")
        if not (root / "crates/forma/tests" / (suite + ".rs")).is_file():
            raise ValueError(f"Missing test suite: {suite}")
        if any(not re.fullmatch(r"[a-z][a-z0-9_]*", test) for test in entry["tests"]):
            raise ValueError(f"Invalid test name: {sid}")
    return records


def passed_tests(output, returncode):
    """No green credit for ignored, filtered-out, absent or failed tests."""
    if returncode != 0:
        return set()
    return set(re.findall(r"^test ([a-z][a-z0-9_]*) \.\.\. ok$", output, re.M))


def evaluate(records, run):
    observed = {}
    for entry in records:
        suite = entry["suite"]
        if suite not in observed:
            result = run(suite)
            observed[suite] = passed_tests(result.stdout, result.returncode)
    return [(e, set(e["tests"]) - observed[e["suite"]]) for e in records]


def cargo_suite(suite):
    return subprocess.run(
        ["cargo", "test", "--color", "never", "--locked", "-p", "forma",
         "--test", suite, "--", "--color", "never"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )


def main():
    requirements = load_requirements(ROOT)
    tracker = (ROOT / "docs/capability-map.md").read_text()
    approved_workshops = {int(n) for n in re.findall(r"^(\d+)\. .* — Approved", tracker, re.M)}
    approved = {rid for rid in requirements if int(rid[4:6]) in approved_workshops}
    records = validate_slices(json.loads(
        (ROOT / "docs/preview-evidence.json").read_text(),
        object_pairs_hook=no_duplicate_keys
    ), approved, ROOT)

    def run(suite):
        result = cargo_suite(suite)
        print(result.stdout, file=sys.stderr)
        return result

    results = evaluate(records, run)
    passed = sum(not missing for _, missing in results)
    print("# Native preview evidence")
    print(f"\n- Scoped checks passed on this checkout: **{passed}/{len(results)}**")
    print("- Scope: native synthetic tests only; not complete alpha or product requirements.")
    print("\n| Slice | Capability | Requirements linked | Result | Limits |")
    print("|---|---|---|---|---|")
    for entry, missing in results:
        status = "PASS" if not missing else "FAIL (not passed: " + ", ".join(sorted(missing)) + ")"
        print(f"| {entry['id']} | {entry['title']} | {', '.join(entry['requirements'])} | {status} | {entry['limits']} |")
    return int(passed != len(results))


if __name__ == "__main__":
    sys.exit(main())
