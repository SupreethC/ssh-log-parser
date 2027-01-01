import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from logparse import parse  # noqa: E402

HEAD = "Jan  1 11:00:00 web sshd[1]: "


def one(message):
    return next(parse([HEAD + message]))


class ParseTests(unittest.TestCase):
    def test_accepted_publickey(self):
        r = one("Accepted publickey for deploy from 192.0.2.10 port 6000 ssh2: ED25519 SHA256:abc")
        self.assertEqual((r["event"], r["user"], r["ip"], r["method"]),
                         ("accepted", "deploy", "192.0.2.10", "publickey"))

    def test_failed_invalid_user(self):
        r = one("Failed password for invalid user admin from 198.51.100.7 port 4000 ssh2")
        self.assertEqual((r["event"], r["user"], r["invalid"]), ("failed", "admin", True))

    def test_username_cannot_fake_source_ip(self):
        r = one("Failed password for invalid user a from 1.1.1.1 port 1 ssh2 "
                "from 198.51.100.7 port 4000 ssh2")
        self.assertEqual(r["ip"], "198.51.100.7")

    def test_iso_timestamp(self):
        line = ("2027-01-01T11:00:00-08:00 web sshd-session[2]: "
                "Invalid user test from 192.0.2.1 port 22")
        self.assertEqual(next(parse([line]))["event"], "invalid_user")

    def test_unrelated_lines_are_ignored(self):
        self.assertEqual(list(parse(["Jan  1 11:00:00 web cron[1]: job ran"])), [])


if __name__ == "__main__":
    unittest.main()
