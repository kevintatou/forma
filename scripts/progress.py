"""Report requirements conservatively; recorded references are not verified evidence."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ID = r"FOR-\d{2}-\d{3}"
ALPHA = {1, 2, 3, 4, 5, 6, 7, 8, 9, 17, 19, 20}
FIELDS = {"issue", "pr", "tests", "ci_run", "revision", "review", "release"}


def load_requirements(root):
    requirements = {}
    paths = sorted((root / "openspec/changes").glob("*/specs/*/spec.md"))
    paths += sorted((root / "openspec/specs").glob("*/spec.md"))
    for path in paths:
        for section in re.split(r"^### Requirement: ", path.read_text(), flags=re.M)[1:]:
            title = section.splitlines()[0]
            markers = re.findall(r"^<!-- requirement-id: (" + ID + r") -->$", section, re.M)
            if len(markers) != 1 or not section.splitlines()[1:2] == [f"<!-- requirement-id: {markers[0]} -->"]:
                raise ValueError(f"Expected one immediate ID: {path}: {title}")
            rid = markers[0]
            if rid in requirements:
                raise ValueError(f"Duplicate ID: {rid}")
            if not 1 <= int(rid[4:6]) <= 32 or int(rid[-3:]) == 0:
                raise ValueError(f"Invalid requirement ID: {rid}")
            requirements[rid] = title
    return requirements


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate evidence key: {key}")
        result[key] = value
    return result


def positive_integer(value):
    return type(value) is int and value > 0


def validate_evidence(evidence, requirements, approved):
    if not isinstance(evidence, dict):
        raise ValueError("Evidence must be an object")
    stages = {}
    for rid, record in evidence.items():
        if rid not in requirements:
            raise ValueError(f"Unknown requirement: {rid}")
        if int(rid[4:6]) not in approved:
            raise ValueError(f"Evidence for unapproved requirement: {rid}")
        if not isinstance(record, dict) or set(record) - FIELDS:
            raise ValueError(f"Invalid evidence: {rid}")
        for key in ("issue", "pr", "ci_run", "review"):
            if key in record and not positive_integer(record[key]):
                raise ValueError(f"Invalid {key}: {rid}")
        if "revision" in record and (not isinstance(record["revision"], str) or not re.fullmatch(r"[0-9a-f]{40}", record["revision"])):
            raise ValueError(f"Invalid revision: {rid}")
        if "tests" in record:
            tests = record["tests"]
            if not isinstance(tests, list) or not tests or any(not isinstance(t, str) or not t.strip() for t in tests) or len(tests) != len(set(tests)):
                raise ValueError(f"Invalid tests: {rid}")
        if "release" in record and (not isinstance(record["release"], str) or not record["release"].strip()):
            raise ValueError(f"Invalid release: {rid}")
        verification = {"tests", "ci_run", "revision", "review"}
        if verification & record.keys() and not verification <= record.keys():
            raise ValueError(f"Incomplete verification references: {rid}")
        gates = ["issue" in record, "pr" in record, verification <= record.keys(), "release" in record]
        if any(gates[i] and not all(gates[:i]) for i in range(len(gates))):
            raise ValueError(f"Missing earlier lifecycle evidence: {rid}")
        stages[rid] = sum(gates)
    return stages


def render(root=ROOT):
    tracker = (root / "docs/capability-map.md").read_text()
    approved = {int(n) for n in re.findall(r"^(\d+)\. .* — Approved", tracker, re.M)}
    requirements = load_requirements(root)
    evidence = json.loads((root / "docs/requirement-evidence.json").read_text(), object_pairs_hook=no_duplicate_keys)
    stages = validate_evidence(evidence, requirements, approved)
    print("# Forma engineering progress")
    print("\n- Engineering workshops agreed in principle: 5/5")
    print(f"- Workshops approved: {len(approved)}/32")
    print(f"- Alpha workshops approved: {len(approved & ALPHA)}/12")
    cloud = root / "docs/cloud-alpha.md"
    if cloud.exists():
        count = len(set(re.findall(r"^(C0[1-7])\. .* — Approved", cloud.read_text(), re.M)))
        print(f"- Cloud workshops approved: {count}/7 (separate track)")
    print(f"- Approved requirements: {sum(int(r[4:6]) in approved for r in requirements)}")
    labels = ["Planning", "Implementation", "Verification", "Release"]
    for i, label in enumerate(labels, 1):
        print(f"- {label} references recorded (not independently verified): {sum(s >= i for s in stages.values())}")
    print("- Independently verified requirements: not evaluated by this offline report")
    print("\nThis report validates reference structure, not remote PRs, CI runs, test coverage or releases. It is not a release gate.")
    print("\n| Requirement | Title | Recorded evidence |\n|---|---|---|")
    for rid, title in sorted(requirements.items()):
        stage = stages.get(rid, 0)
        status = labels[stage - 1].lower() + " references recorded" if stage else "approved" if int(rid[4:6]) in approved else "draft"
        print(f"| {rid} | {title.replace('|', '/')} | {status} |")


if __name__ == "__main__":
    render()
