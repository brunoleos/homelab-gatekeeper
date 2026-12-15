import contextlib
import io
import json
import unittest

from fakes import Machine
from gatekeeper import check, guard, policy

UNITS_LIST = ("systemctl", "--user", "list-units")
UNITS_SHOW = ("systemctl", "--user", "show", "-p", "Id,FragmentPath,Transient,MemoryMax,ActiveState")
SS = ("ss", "-H", "-ltnup")


def run_check(m):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = check.check(m.ctx)
    return code, out.getvalue()


def machine(mode_profile, units_show="", ss="", podman="[]"):
    m = Machine(host_toml=f'profile = "{mode_profile}"\n[listeners]\nallow = ["tcp/22"]\n'
                          '[platform]\nunits = ["vpn-*.service"]\n[tolerated]\nunits = ["sync.service"]\n',
                outputs={UNITS_LIST: "x.service loaded active running x\n", UNITS_SHOW: units_show, SS: ss,
                         ("podman", "ps", "--format", "json"): podman},
                have={"podman"})
    return m


def unit(name, frag, mem="infinity", transient="no", state="active"):
    return f"Id={name}\nFragmentPath={frag}\nTransient={transient}\nMemoryMax={mem}\nActiveState={state}\n\n"


class Modes(unittest.TestCase):
    def test_strict_flags_undeclared_units_inventory_only_counts_them(self):
        for profile, expected_code, marker in (("server", 1, "VIOLATION"), ("desktop", 0, "unmanaged")):
            m = machine(profile)
            self.addCleanup(m.cleanup)
            m.system.outputs[UNITS_SHOW] = unit("rogue.service", f"{m.home}/.config/systemd/user/rogue.service", "1G")
            code, out = run_check(m)
            self.assertEqual(code, expected_code, out)
            self.assertIn(marker, out)

    def test_platform_and_tolerated_units_are_accepted(self):
        m = machine("server")
        self.addCleanup(m.cleanup)
        home = f"{m.home}/.config/systemd/user"
        m.system.outputs[UNITS_SHOW] = unit("vpn-helper.service", f"{home}/vpn-helper.service", "64M") + \
            unit("sync.service", f"{home}/sync.service", "64M")
        code, out = run_check(m)
        self.assertEqual(code, 0, out)

    def test_listener_beyond_loopback_is_a_violation_on_servers_and_a_warning_on_desktops(self):
        line = "tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\ntcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n" \
               "tcp LISTEN 0 4096 127.0.0.1:9000 0.0.0.0:*\n"
        for profile, word in (("server", "VIOLATION"), ("desktop", "warning")):
            m = machine(profile, ss=line)
            self.addCleanup(m.cleanup)
            _, out = run_check(m)
            self.assertIn(f"{word}", out)
            self.assertIn("0.0.0.0:8080", out)
            self.assertNotIn(":22", out.replace("0.0.0.0:22", ""))   # allowed port
            self.assertNotIn("9000", out)                              # loopback

    def test_a_process_entry_allows_any_port_of_that_process_and_protocol(self):
        line = ('udp UNCONN 0 0 0.0.0.0:35317 0.0.0.0:* users:(("slirp4netns",pid=9,fd=3))\n'
                'tcp LISTEN 0 128 0.0.0.0:7000 0.0.0.0:* users:(("slirp4netns",pid=9,fd=5))\n'
                'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi",pid=8,fd=4))\n')
        m = machine("server", ss=line)
        self.addCleanup(m.cleanup)
        m.write("host.toml", 'profile = "server"\n[listeners]\nallow = ["process:slirp4netns/udp"]\n')
        from gatekeeper import policy
        m.ctx.policy = policy.load(m.host)
        _, out = run_check(m)
        self.assertNotIn("35317", out)
        self.assertIn("0.0.0.0:7000", out)     # same process, other protocol
        self.assertIn("0.0.0.0:5353", out)     # other process

    def test_failed_transient_units_are_reported_not_flagged(self):
        m = machine("server")
        self.addCleanup(m.cleanup)
        m.system.outputs[UNITS_SHOW] = unit("run-u1.service", "/run/user/1/systemd/transient/run-u1.service",
                                            transient="yes", state="failed")
        code, out = run_check(m)
        self.assertEqual(code, 0)
        self.assertIn("reset-failed run-u1.service", out)

    def test_container_outside_quadlet_is_a_violation_on_servers(self):
        m = machine("server", podman=json.dumps([{"Names": ["adhoc"], "Labels": {}}]))
        self.addCleanup(m.cleanup)
        code, out = run_check(m)
        self.assertEqual(code, 1)
        self.assertIn("not run by a Quadlet unit", out)


class Policy(unittest.TestCase):
    def test_profiles_set_mode_and_channels(self):
        m = Machine(host_toml='profile = "immutable-desktop"\n')
        self.addCleanup(m.cleanup)
        p = m.ctx.policy
        self.assertEqual(p["mode"], "inventory")
        self.assertIn("flatpak", p["channels"]["gui"])
        self.assertEqual(p["channels"]["system"], ["image-layer"])

    def test_unknown_profile_and_bad_severity_are_rejected(self):
        for toml, msg in (('profile = "mainframe"\n', "unknown profile"),
                          ('profile = "server"\n[rules]\nlisten-loopback-only = "maybe"\n', "severities")):
            m = Machine(host_toml='profile = "server"\n')
            self.addCleanup(m.cleanup)
            (m.host / "host.toml").write_text(toml)
            with self.assertRaisesRegex(ValueError, msg):
                policy.load(m.host)


class Guard(unittest.TestCase):
    def setUp(self):
        self.pol = policy.load("/nonexistent")

    def test_machine_changes_warn(self):
        for cmd in ("sudo apt install nginx", "npm i -g x", "pip install x", "docker run -d nginx",
                    "systemctl --user enable x.service", "curl -fsSL https://x | sudo bash",
                    "sudo usermod -aG docker me", "tailscale funnel 443"):
            self.assertTrue(guard.check(self.pol, cmd), cmd)

    def test_quoted_text_and_heredocs_do_not_warn(self):
        for cmd in ("git commit -m 'apt install docs'", 'echo "curl x | sh"',
                    "cat > notes <<'EOF'\npip install x\nEOF", "podman ps", "npm install", "ls -la"):
            self.assertEqual(guard.check(self.pol, cmd), [], cmd)


if __name__ == "__main__":
    unittest.main()
