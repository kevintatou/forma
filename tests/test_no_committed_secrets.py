"""Development keys and tokens are generated per run and never committed."""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A PEM header followed by key material, or a three-part signed JWT.
PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+/]{40}")
SIGNED_JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{40,}")


def secrets_in(data):
    return bool(PRIVATE_KEY.search(data) or SIGNED_JWT.search(data))


class CommittedSecrets(unittest.TestCase):
    def test_tracked_files_hold_no_private_keys_or_signed_tokens(self):
        listed = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        offenders = [
            name for name in listed.decode().split("\0")
            if name and (ROOT / name).is_file() and secrets_in((ROOT / name).read_bytes())
        ]
        self.assertEqual(offenders, [])

    def test_the_check_detects_both_shapes(self):
        # Assembled at run time so this file does not match itself.
        key = b"-----BEGIN " + b"PRIVATE KEY-----\n" + b"A" * 64
        token = b"eyJ" + b"a" * 20 + b".eyJ" + b"b" * 20 + b"." + b"c" * 43
        self.assertTrue(secrets_in(key))
        self.assertTrue(secrets_in(token))
        self.assertFalse(secrets_in(b"-----BEGIN " + b"PRIVATE KEY----- is documented here"))


if __name__ == "__main__":
    unittest.main()
