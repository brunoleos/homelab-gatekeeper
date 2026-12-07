import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "privacy-check"

# Fake leaks are assembled at run time, so this file does not trip the check it tests.
AT, TS = "@", ".ts" + ".net"
LEAK_MAIL = "jane.doe" + AT + "corp.example.io"
LEAK_HOST = "box.tail" + "abc123" + TS
LEAK_IP = ".".join(["100", "101", "102", "103"])
LEAK_AUTHOR = "me" + AT + "my-vm.tail" + "123456" + TS


def run(repo, env_extra=None):
    env = {**os.environ, "GATEKEEPER_PRIVACY_PATTERNS": str(Path(repo) / ".no-patterns"), **(env_extra or {})}
    return subprocess.run([sys.executable, str(SCRIPT), str(repo)], capture_output=True, text=True, env=env)


class PrivacyCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        for k, v in (("user.name", "someone"), ("user.email", "1+someone@users.noreply.github.com")):
            subprocess.run(["git", "-C", str(self.repo), "config", k, v], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        (self.repo / name).write_text(text)

    def commit(self):
        subprocess.run(["git", "-C", str(self.repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "x"], check=True)

    def test_clean_repository_passes(self):
        self.write("README.md", "Contact: 1+someone@users.noreply.github.com, see example-host.\n")
        self.commit()
        r = run(self.repo)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_builtin_leaks_are_caught_and_masked(self):
        self.write("notes.md", f"mail me at {LEAK_MAIL}\nhost {LEAK_HOST} at {LEAK_IP}\n")
        r = run(self.repo)
        self.assertEqual(r.returncode, 1)
        for kind in ("e-mail address", "Tailscale MagicDNS name", "Tailscale/CGNAT IPv4"):
            self.assertIn(kind, r.stdout)
        self.assertNotIn("jane.doe", r.stdout)          # the leak is masked, not reprinted

    def test_personal_patterns_come_from_outside_the_repo(self):
        pats = Path(self.tmp.name + "-patterns")
        pats.write_text("# private\nsecret-hostname\n")
        self.addCleanup(pats.unlink)
        self.write("deploy.md", "ssh secret-hostname\n")
        r = run(self.repo, {"GATEKEEPER_PRIVACY_PATTERNS": str(pats)})
        self.assertEqual(r.returncode, 1)
        self.assertIn("personal pattern #2", r.stdout)

    def test_history_is_scanned_even_after_the_file_is_fixed(self):
        self.write("a.md", f"leak: {LEAK_MAIL}\n")
        self.commit()
        self.write("a.md", "fixed\n")
        self.commit()
        r = run(self.repo)
        self.assertEqual(r.returncode, 1)
        self.assertIn("history", r.stdout)

    def test_decorators_in_history_are_not_e_mails(self):
        self.write("t.py", f"import unittest\n\n{AT}unittest.skipUnless(True, 'x')\nclass T: pass\n")
        self.commit()
        r = run(self.repo)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_commit_author_email_is_checked(self):
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", LEAK_AUTHOR], check=True)
        self.write("a.md", "ok\n")
        self.commit()
        r = run(self.repo)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
