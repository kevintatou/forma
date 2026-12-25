"""Reject direct protocol-engine dependencies in Forma's root Cargo workspace.

Run: cargo metadata --locked --no-deps --format-version 1 | python3 scripts/check_engine_boundary.py
Separate experiment workspaces are intentionally outside this gate.
A private, explicitly approved adapter is the only exception, and its git
sources must be the approved fork at a full commit.
"""

import json
import re
import sys

ENGINE_FAMILIES = ("authkestra", "oauth-as", "oxide-auth")
# Exact (workspace package, engine family) pairs. Add one only after an ADR.
# forma-authkestra: ADR 0006 (selection) and ADR 0007 (temporary fork pin).
APPROVED_ADAPTERS = frozenset({("forma-authkestra", "authkestra")})
# Adapters may only be used by first-party tests, never by a shipped crate.
ADAPTER_PACKAGES = frozenset(package for package, _ in APPROVED_ADAPTERS)
# The one fork ADR 0007 permits, and only at a full commit.
APPROVED_GIT = re.compile(
    r"git\+https://github\.com/kevintatou/authkestra\?rev=[0-9a-f]{40}"
)


def approved_source(source):
    return source.startswith("registry+") or APPROVED_GIT.fullmatch(source) is not None


def violations(metadata):
    members = set(metadata["workspace_members"])
    failures = []
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        for dependency in package["dependencies"]:
            # Cargo metadata's name is the original package name, even if renamed.
            name = dependency["name"].lower().replace("_", "-")
            if name in ADAPTER_PACKAGES and dependency.get("kind") != "dev":
                failures.append(f"{package['name']} depends on private adapter {name}")
            for family in ENGINE_FAMILIES:
                if name == family or name.startswith(f"{family}-"):
                    if (package["name"], family) not in APPROVED_ADAPTERS:
                        failures.append(f"{package['name']} directly depends on {name}")
                    elif not approved_source(dependency.get("source") or ""):
                        failures.append(f"{package['name']} uses an unapproved source for {name}")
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
