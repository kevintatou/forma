import unittest

from check_engine_boundary import violations


FORK = "git+https://github.com/kevintatou/authkestra"


def fixture(*dependencies, package="forma"):
    return {
        "workspace_members": ["forma-id"],
        "packages": [
            {
                "id": "forma-id",
                "name": package,
                "dependencies": list(dependencies),
            },
            {
                "id": "external-id",
                "name": "external",
                "dependencies": [{"name": "authkestra-op"}],
            },
        ],
    }


class EngineBoundaryTests(unittest.TestCase):
    def test_engine_neutral_dependencies_pass(self):
        self.assertEqual(violations(fixture({"name": "serde"})), [])

    def test_engine_dependency_fails_even_with_an_alias(self):
        self.assertEqual(
            violations(fixture({"name": "authkestra-op", "rename": "protocol"})),
            ["forma directly depends on authkestra-op"],
        )

    def test_alternative_engine_and_dev_dependency_are_not_exempt(self):
        self.assertEqual(
            violations(fixture({"name": "oauth-as", "kind": "dev"})),
            ["forma directly depends on oauth-as"],
        )
        self.assertEqual(
            violations(fixture({"name": "oxide_auth", "kind": "build"})),
            ["forma directly depends on oxide-auth"],
        )

    def test_unrelated_prefix_is_not_a_match(self):
        self.assertEqual(violations(fixture({"name": "authkestraish"})), [])

    def test_approved_adapter_needs_the_fork_at_a_full_commit_or_a_release(self):
        def check(source, package="forma-authkestra"):
            return violations(fixture({"name": "authkestra-op", "source": source}, package=package))

        self.assertEqual(check(f"{FORK}?rev={'a' * 40}"), [])
        self.assertEqual(check("registry+https://github.com/rust-lang/crates.io-index"), [])
        for source in (
            None,
            FORK,
            f"{FORK}?branch=main",
            f"{FORK}?rev=1032885",
            f"git+https://github.com/other/authkestra?rev={'a' * 40}",
        ):
            self.assertEqual(
                check(source),
                ["forma-authkestra uses an unapproved source for authkestra-op"],
            )
        self.assertEqual(
            check(f"{FORK}?rev={'a' * 40}", package="forma"),
            ["forma directly depends on authkestra-op"],
        )

    def test_approved_adapter_cannot_use_another_engine(self):
        self.assertEqual(
            violations(fixture({"name": "oauth-as"}, package="forma-authkestra")),
            ["forma-authkestra directly depends on oauth-as"],
        )

    def test_adapter_is_only_a_dev_dependency(self):
        self.assertEqual(
            violations(fixture({"name": "forma-authkestra", "kind": None})),
            ["forma depends on private adapter forma-authkestra"],
        )
        self.assertEqual(
            violations(fixture({"name": "forma-authkestra", "kind": "dev"})), []
        )


if __name__ == "__main__":
    unittest.main()
