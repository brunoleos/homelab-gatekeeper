import contextlib
import io
import json
import os
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from fakes import FakeSystem, Machine
from gatekeeper import audit, backup, clean, updates
from gatekeeper.context import Fail


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = fn(*a)
    return result, out.getvalue()


class Audit(unittest.TestCase):
    def setUp(self):
        self.m = Machine(outputs={
            ("sudo", "-n", "sshd", "-T"): "permitrootlogin yes\npasswordauthentication no\nx11forwarding yes\n",
            ("id", "-Gn"): "me sudo docker\n",
            ("sudo", "-n", "-l"): "User me may run:\n    (ALL) NOPASSWD: ALL\n",
            ("apt", "list", "--upgradable"): "Listing...\nopenssl/noble-security 3.0 arm64 [upgradable]\nvim/noble-updates 9 arm64\n",
            ("systemctl", "is-enabled", "unattended-upgrades"): "enabled\n",
        }, have={"apt"})
        self.addCleanup(self.m.cleanup)
        self._flags = (audit.REBOOT_FLAG, audit.JOURNAL_DIR)
        audit.REBOOT_FLAG, audit.JOURNAL_DIR = self.m.home / "reboot-required", self.m.home
        self.addCleanup(lambda: setattr(audit, "REBOOT_FLAG", self._flags[0]))
        self.addCleanup(lambda: setattr(audit, "JOURNAL_DIR", self._flags[1]))

    def whats(self):
        return {(f["severity"], f["what"]) for f in audit.run(self.m.ctx)}

    def test_access_findings(self):
        w = self.whats()
        self.assertIn(("high", "SSH allows root login with a password"), w)
        self.assertIn(("high", "the user is in the docker group, which is root-equivalent"), w)
        self.assertTrue(any("passwordless sudo" in x for _, x in w))
        self.assertIn(("low", "SSH X11 forwarding is on"), w)
        self.assertFalse(any("SSH accepts passwords" in x for _, x in w))

    def test_security_updates_and_pending_reboot(self):
        (self.m.home / "reboot-required").write_text("")
        w = self.whats()
        self.assertIn(("high", "1 security update(s) pending (2 updates in all)"), w)
        self.assertIn(("medium", "a reboot is pending (kernel or core library update)"), w)

    def test_loose_secret_files_and_secrets_in_environment(self):
        s = self.m.ctx.secrets
        s.mkdir(parents=True, mode=0o700)
        (s / "app.env").write_text("TOKEN=x\n")
        (s / "app.env").chmod(0o644)
        units = self.m.home / ".config/systemd/user"
        units.mkdir(parents=True)
        (units / "app.service").write_text("[Service]\nEnvironment=API_TOKEN=abc\n")
        w = self.whats()
        self.assertIn(("high", "app.env is readable by other users"), w)
        self.assertTrue(any("Environment=" in x and sev == "medium" for sev, x in w))

    def test_unreadable_ssh_config_is_reported_not_passed(self):
        m = Machine(have={"sshd"})
        self.addCleanup(m.cleanup)
        m.system.run = lambda *cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "sudo: a password is required")
        self.assertTrue(any("not audited" in f["what"] for f in audit.run(m.ctx)))

    def test_exit_code_reflects_high_findings(self):
        code, _ = quiet(audit.main, self.m.ctx)
        self.assertEqual(code, 1)


class Updates(unittest.TestCase):
    def test_apt_security_updates_are_named(self):
        m = Machine(outputs={("apt", "list", "--upgradable"):
                             "Listing...\nopenssl/noble-security 3.0 arm64\nvim/noble-updates 9 arm64\n"}, have={"apt"})
        self.addCleanup(m.cleanup)
        items = updates.gather(m.ctx)
        self.assertIn("2 package update(s), 1 security: openssl", [i["what"] for i in items])


class Clean(unittest.TestCase):
    def test_keeps_current_and_previous_versions_and_never_deletes(self):
        m = Machine()
        self.addCleanup(m.cleanup)
        base = m.home / "apps/demo"
        for i, v in enumerate(("1.0", "2.0", "3.0")):
            (base / v).mkdir(parents=True)
            (base / v / "bin").write_text("x" * 100)
            os.utime(base / v, (time.time() - 100 + i, time.time() - 100 + i))
        (base / "current").symlink_to("3.0")
        venvs = m.home / ".venvs"
        (venvs / "tool.antigo-2026-01-01").mkdir(parents=True)
        (venvs / "tool.antigo-2026-01-01" / "f").write_text("y" * 10)
        whats = [i["what"] for i in clean.plan(m.ctx)]
        self.assertIn("old artifact demo 1.0", whats)
        self.assertNotIn("old artifact demo 2.0", whats)          # the rollback window
        self.assertIn("stale venv tool.antigo-2026-01-01", whats)
        self.assertTrue((base / "1.0").exists())                  # nothing deleted

    def test_docker_sizes_are_parsed(self):
        self.assertEqual(clean._parse_size("2.8GB (100%)"), 2_800_000_000)
        self.assertEqual(clean._parse_size("0B"), 0)


class FakeRestic(FakeSystem):
    """restic with a snapshot of the files given; `restore` copies them into the target."""

    def __init__(self, home, files, snap_time):
        super().__init__(home, have={"restic"})
        self.files, self.snap_time, self.envs = files, snap_time, []

    def run(self, *cmd, check=False, cwd=None, env=None):
        self.calls.append(cmd)
        self.envs.append(env)
        if cmd[:2] == ("restic", "snapshots"):
            return subprocess.CompletedProcess(cmd, 0, json.dumps(
                [{"id": "abcdef123456", "short_id": "abcdef12", "time": self.snap_time}]), "")
        if cmd[:2] == ("restic", "ls"):
            out = "\n".join(json.dumps({"type": "file", "path": str(f), "struct_type": "node"}) for f in self.files)
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd[:2] == ("restic", "restore"):
            target = Path(cmd[cmd.index("--target") + 1])
            for f in self.files:
                dest = target / str(f).lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dest)
        return subprocess.CompletedProcess(cmd, 0, "", "")


class Backup(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)
        self.data = self.m.home / "data"
        self.data.mkdir()
        self.files = []
        for i in range(3):
            f = self.data / f"f{i}"
            f.write_text(f"content {i}")
            os.utime(f, (time.time() - 3600, time.time() - 3600))
            self.files.append(f)
        pw = self.m.home / "pw"
        pw.write_text("secret")
        pw.chmod(0o600)
        self.m.write("backup.toml", f'repository = "/srv/restic"\npassword-file = "{pw}"\npaths = ["{self.data}"]\n'
                                    'schedule = "daily"\nkeep = { daily = 3 }\n')

    def use(self, snap_time):
        self.m.ctx.system = FakeRestic(self.m.home, self.files, snap_time)
        return self.m.ctx.system

    def test_run_backs_up_then_prunes_with_retention(self):
        fake = self.use("2026-12-07T10:00:00Z")
        quiet(backup.run, self.m.ctx)
        self.assertEqual(fake.calls[0][:4], ("restic", "backup", "--tag", "gatekeeper"))
        self.assertIn(("restic", "forget", "--prune", "--tag", "gatekeeper", "--keep-daily", "3"), fake.calls)
        self.assertEqual(fake.envs[0]["RESTIC_REPOSITORY"], "/srv/restic")

    def test_check_flags_a_stale_snapshot_and_reads_nanoseconds(self):
        self.use("2020-01-01T00:00:00.123456789+00:00")
        code, out = quiet(backup.check, self.m.ctx)
        self.assertEqual(code, 1)
        self.assertIn("STALE", out)

    def test_restore_test_compares_hashes(self):
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        self.use(now)
        code, out = quiet(backup.restore_test, self.m.ctx)
        self.assertEqual(code, 0, out)
        self.assertIn("3 files restored", out)

    def test_loose_password_file_is_refused(self):
        (self.m.home / "pw").chmod(0o644)
        self.use("2026-12-07T10:00:00Z")
        with self.assertRaisesRegex(Fail, "mode 600"):
            backup.config(self.m.ctx)


if __name__ == "__main__":
    unittest.main()
