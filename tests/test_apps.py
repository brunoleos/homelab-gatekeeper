import contextlib
import io
import json
import unittest

from fakes import Machine
from gatekeeper import apps
from gatekeeper.context import Fail

UNIT = "[Unit]\nDescription=demo {v}\n\n[Service]\nExecStart=%h/apps/demo/current/bin/demo\n\n[Install]\nWantedBy=default.target\n"
DROPIN = "[Service]\nMemoryMax=64M\n"


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        fn(*a)
    return out.getvalue()


class Deploy(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)
        url, self.sha1 = self.m.artifact("demo", {"__version__": "1.0", "deploy/demo.service": UNIT.format(v="1.0")})
        _, self.sha2 = self.m.artifact("demo", {"__version__": "2.0", "deploy/demo.service": UNIT.format(v="2.0")})
        self.m.write("apps/demo/app.toml", f'version = "1.0"\nartifact = "{url}"\nsha256 = "{self.sha1}"\n')
        self.m.write("apps/demo/demo.service.d/platform.conf", DROPIN)
        self.units = self.m.home / ".config/systemd/user"

    def test_deploy_installs_units_dropins_and_records_state(self):
        quiet(apps.deploy, self.m.ctx, "demo")
        self.assertTrue((self.units / "demo.service").exists())
        self.assertEqual((self.units / "demo.service.d/platform.conf").read_text(), DROPIN)
        st = json.loads((self.m.home / ".local/share/gatekeeper/installed/demo.json").read_text())
        self.assertEqual((st["version"], st["limited"]), ("1.0", ["demo.service"]))
        self.assertEqual((self.m.home / "apps/demo/current").resolve().name, "1.0")
        self.assertIn(("systemctl", "--user", "restart", "demo.service"), self.m.system.calls)

    def test_bump_shows_the_deploy_diff_and_updates_app_toml(self):
        quiet(apps.deploy, self.m.ctx, "demo")
        out = quiet(apps.bump, self.m.ctx, "demo", "2.0")
        self.assertIn("+Description=demo 2.0", out)
        toml = (self.m.host / "apps/demo/app.toml").read_text()
        self.assertIn('version = "2.0"', toml)
        self.assertIn(self.sha2, toml)

    def test_tampered_artifact_is_refused(self):
        toml = self.m.host / "apps/demo/app.toml"
        toml.write_text(toml.read_text().replace(self.sha1, "0" * 64))
        with self.assertRaisesRegex(Fail, "sha256 mismatch"):
            quiet(apps.deploy, self.m.ctx, "demo")

    def test_refused_deploy_without_memory_limit_leaves_everything_as_it_was(self):
        quiet(apps.deploy, self.m.ctx, "demo")
        before = {p: p.read_text() for p in self.units.rglob("*") if p.is_file()}
        (self.m.host / "apps/demo/demo.service.d/platform.conf").unlink()
        with self.assertRaisesRegex(Fail, "no MemoryMax"):
            quiet(apps.deploy, self.m.ctx, "demo")
        after = {p: p.read_text() for p in self.units.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_remove_deletes_what_was_installed(self):
        quiet(apps.deploy, self.m.ctx, "demo")
        quiet(apps.remove, self.m.ctx, "demo")
        self.assertFalse((self.units / "demo.service").exists())
        self.assertFalse((self.units / "demo.service.d").exists())
        self.assertIsNone(apps.installed(self.m.ctx, "demo"))

    def test_missing_secret_is_refused(self):
        toml = self.m.host / "apps/demo/app.toml"
        toml.write_text(toml.read_text() + 'secrets = ["API_KEY"]\n')
        with self.assertRaisesRegex(Fail, "missing .*demo.env"):
            quiet(apps.deploy, self.m.ctx, "demo")


class ContainerRules(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)
        self.m.write("apps/web/app.toml", "")

    def findings(self, container, dropin=None):
        self.m.write("apps/web/web.container", container)
        if dropin:
            self.m.write("apps/web/web.container.d/platform.conf", dropin)
        files = apps.unit_files(self.m.ctx, "web", None)
        return apps.static_findings(self.m.ctx, "web", files, {})

    def test_unpinned_image_and_public_port_are_denied(self):
        f = self.findings("[Container]\nImage=docker.io/library/nginx:1.27\nPublishPort=8080:80\n")
        msgs = " ".join(m for s, m in f if s == "deny")
        self.assertIn("not pinned by digest", msgs)
        self.assertIn("beyond loopback", msgs)

    def test_dropin_rules_count_too(self):
        f = self.findings("[Container]\nImage=docker.io/library/nginx@sha256:" + "a" * 64 + "\n",
                          "[Container]\nNetwork=host\n")
        self.assertIn(("deny", "web: web.container: uses the host network"), f)

    def test_host_can_relax_a_rule_to_warn(self):
        self.m.write("host.toml", 'profile = "server"\n[rules]\nimage-pinned-by-digest = "warn"\n')
        from gatekeeper import policy
        self.m.ctx.policy = policy.load(self.m.host)
        f = self.findings("[Container]\nImage=docker.io/library/nginx:1.27\nPublishPort=127.0.0.1:8080:80\n")
        self.assertEqual([s for s, _ in f], ["warn"])

    def test_quadlet_dropins_are_merged_into_one_file(self):
        self.m.write("apps/web/web.container", "[Container]\nImage=docker.io/library/nginx@sha256:" + "a" * 64
                     + "\n\n[Install]\nWantedBy=default.target\n")
        self.m.write("apps/web/web.container.d/platform.conf", "[Container]\nPublishPort=127.0.0.1:8080:80\n\n"
                     "[Service]\nMemoryMax=32M\n")
        quiet(apps.deploy, self.m.ctx, "web")
        installed = (self.m.home / ".config/containers/systemd/web.container").read_text()
        self.assertIn("PublishPort=127.0.0.1:8080:80", installed)
        self.assertIn("MemoryMax=32M", installed)
        self.assertFalse((self.m.home / ".config/containers/systemd/web.container.d").exists())


if __name__ == "__main__":
    unittest.main()
