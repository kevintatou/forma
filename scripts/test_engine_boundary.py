import unittest

from check_engine_boundary import violations


def fixture(*dependencies):
    return {
        "workspace_members": ["forma-id"],
        "packages": [
            {
                "id": "forma-id",
                "name": "forma",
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


if __name__ == "__main__":
    unittest.main()
