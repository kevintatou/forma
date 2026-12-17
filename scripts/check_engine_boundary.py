"""Reject direct protocol-engine dependencies in Forma's root Cargo workspace.

Run: cargo metadata --locked --no-deps --format-version 1 | python3 scripts/check_engine_boundary.py
Separate experiment workspaces are intentionally outside this gate.
A private, explicitly approved adapter is the only future exception.
"""

import json
import sys

ENGINE_FAMILIES = ("authkestra", "oauth-as", "oxide-auth")
# No adapter has been approved. Add an exact (workspace package, engine family)
# pair only after the protocol selection ADR and adapter privacy review.
APPROVED_ADAPTERS = frozenset()


def violations(metadata):
    members = set(metadata["workspace_members"])
    failures = []
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        for dependency in package["dependencies"]:
            # Cargo metadata's name is the original package name, even if renamed.
            name = dependency["name"].lower().replace("_", "-")
            for family in ENGINE_FAMILIES:
                if name == family or name.startswith(f"{family}-"):
                    if (package["name"], family) not in APPROVED_ADAPTERS:
                        failures.append(f"{package['name']} directly depends on {name}")
    return sorted(set(failures))


def main():
    failures = violations(json.load(sys.stdin))
    if failures:
        for failure in failures:
            print(f"Engine boundary violation: {failure}", file=sys.stderr)
        return 1
    print("Forma workspace engine dependency boundary passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
