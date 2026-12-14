"""Generate a conservative traceability summary; no network access required."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ID = r"FOR-\d{2}-\d{3}"

def render():
    tracker = (ROOT / "docs/capability-map.md").read_text()
    approved = {int(n) for n in re.findall(r"^(\d+)\. .* — Approved", tracker, re.M)}
    cloud_tracker = (ROOT / "docs/cloud-alpha.md").read_text()
    cloud_approved = set(re.findall(r"^(C0[1-7])\. .* — Approved", cloud_tracker, re.M))
    alpha = {1,2,3,4,5,6,7,8,9,17,19,20}
    requirements = {}
    paths = sorted((ROOT / "openspec/changes").glob("*/specs/*/spec.md"))
    paths += sorted((ROOT / "openspec/specs").glob("*/spec.md"))
    for path in paths:
        for section in re.split(r"^### Requirement: ", path.read_text(), flags=re.M)[1:]:
            title = section.splitlines()[0]
            m = re.search(r"^<!-- requirement-id: (" + ID + r") -->$", section, re.M)
            if not m:
                raise ValueError(f"Missing ID: {path}: {title}")
            rid = m.group(1)
            if rid in requirements:
                raise ValueError(f"Duplicate ID: {rid}")
            requirements[rid] = title
    evidence = json.loads((ROOT / "docs/requirement-evidence.json").read_text())
    counts = dict.fromkeys(["planned","implemented","verified","released"], 0)
    for rid, record in evidence.items():
        if rid not in requirements:
            raise ValueError(f"Unknown requirement: {rid}")
        required = ["issue", "pr", "tests", "ci_run", "revision", "review", "release"]
        if not isinstance(record, dict) or set(record) - set(required):
            raise ValueError(f"Invalid evidence: {rid}")
        gates = [bool(record.get("issue")), bool(record.get("pr")),
                 all(record.get(k) for k in ("tests","ci_run","revision","review")),
                 bool(record.get("release"))]
        if any(gates[i] and not all(gates[:i]) for i in range(len(gates))):
            raise ValueError(f"Missing earlier lifecycle evidence: {rid}")
        for key, gate in zip(counts, gates):
            counts[key] += int(gate)
    print("# Forma engineering progress")
    print("\n- Engineering workshops agreed in principle: 5/5 (EW03–05 recorded in ADRs; review and implementation separate)")
    print(f"\n- Workshops approved: {len(approved)}/32")
    print(f"- Alpha workshops approved: {len(approved & alpha)}/12")
    print(f"- Cloud alpha workshops approved: {len(cloud_approved)}/7 (separate track)")
    print(f"- Approved requirements: {sum(int(r[4:6]) in approved for r in requirements)}")
    for key, count in counts.items():
        print(f"- {key.title()} (recorded evidence): {count}")
    print("\nEvidence links require review; this report does not verify remote CI or releases.")
    print("\n| Requirement | Title | Evidence |\n|---|---|---|")
    for rid, title in sorted(requirements.items()):
        record = evidence.get(rid, {})
        status = "released" if record.get("release") else "verified" if record.get("ci_run") and record.get("review") and record.get("tests") and record.get("revision") else "implemented" if record.get("pr") else "planned" if record.get("issue") else "approved" if int(rid[4:6]) in approved else "draft"
        print(f"| {rid} | {title.replace('|', '/')} | {status} |")

if __name__ == "__main__":
    render()
