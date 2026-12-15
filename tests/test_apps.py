import contextlib
import io
import json
import subprocess
import unittest
from pathlib import Path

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


PINNED = "docker.io/library/debian@sha256:" + "b" * 64
BUILT = ("[Container]\nImage=localhost/stt:1.0\n\n[Service]\nMemoryMax=64M\n\n[Install]\nWantedBy=default.target\n")


class Build(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)
        self.m.write("apps/stt/app.toml", 'version = "1.0"\n[build]\nimage = "localhost/stt:1.0"\nmemory = "1G"\n'
                     '[build.args]\nVERSION = "1.0"\n')
        self.m.write("apps/stt/build/Containerfile", f"FROM {PINNED} AS src\nRUN make\nFROM src\nCOPY x /x\n")
        self.m.write("apps/stt/stt.container", BUILT)

    def builds(self):
        return [c for c in self.m.system.calls if "build" in c and "podman" in c]

    def test_deploy_builds_the_image_with_the_context_hash_and_records_it(self):
        quiet(apps.deploy, self.m.ctx, "stt")
        (call,) = self.builds()
        want = apps.build_hash(self.m.ctx, "stt")
        self.assertIn(f"gatekeeper.build={want}", call)
        self.assertIn("MemoryMax=1G", call)
        self.assertIn("VERSION=1.0", call)
        st = json.loads((self.m.home / ".local/share/gatekeeper/installed/stt.json").read_text())
        self.assertEqual(st["build"], want)

    def test_an_image_with_the_same_hash_is_not_rebuilt(self):
        want = apps.build_hash(self.m.ctx, "stt")
        self.m.system.outputs[("podman", "image", "inspect")] = want + "\n"
        quiet(apps.deploy, self.m.ctx, "stt")
        self.assertEqual(self.builds(), [])

    def test_a_changed_context_changes_the_hash(self):
        before = apps.build_hash(self.m.ctx, "stt")
        self.m.write("apps/stt/build/extra.conf", "x=1\n")
        self.assertNotEqual(before, apps.build_hash(self.m.ctx, "stt"))

    def test_unpinned_base_and_non_local_tag_are_denied(self):
        self.m.write("apps/stt/build/Containerfile", "FROM debian:12\n")
        self.m.write("apps/stt/app.toml", '[build]\nimage = "docker.io/me/stt:1"\n')
        with self.assertRaises(Fail) as e:
            quiet(apps.deploy, self.m.ctx, "stt")
        self.assertIn("base image not pinned by digest (debian:12)", str(e.exception))
        self.assertIn("must be localhost/", str(e.exception))
        self.assertEqual(self.builds(), [])

    def test_stage_names_and_continuations_are_understood(self):
        self.assertEqual(apps.containerfile_bases("FROM --platform=$X \\\n  a@sha256:1 AS b\nFROM b\n"),
                         [("a@sha256:1", "b"), ("b", None)])

    def test_check_flags_a_recipe_changed_after_deploy(self):
        from gatekeeper import check
        quiet(apps.deploy, self.m.ctx, "stt")
        self.m.write("apps/stt/build/Containerfile", f"FROM {PINNED}\nRUN make other\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check.check(self.m.ctx)
        self.assertEqual(rc, 1)
        self.assertIn("apps/stt/build/ changed since the last deploy", out.getvalue())

    def test_bump_refuses_a_built_app(self):
        with self.assertRaisesRegex(Fail, "built on the host"):
            quiet(apps.bump, self.m.ctx, "stt", "2.0")


class BuildSource(unittest.TestCase):
    """[build.source]: a real git repository (file://) cloned into a copy of the build context."""

    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)
        repo = self.m.home / "upstream"
        repo.mkdir()
        git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        (repo / "app.py").write_text("print('v1')\n")
        subprocess.run(git + ["add", "."], check=True)
        subprocess.run(git + ["commit", "-q", "-m", "v1"], check=True)
        subprocess.run(git + ["tag", "-a", "v1", "-m", "v1"], check=True)
        self.commit = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.url = f"file://{repo}"
        self.m.write("apps/web/build/Containerfile", f"FROM {PINNED}\nCOPY src/ /app/\n")
        self.m.write("apps/web/web.container", BUILT.replace("localhost/stt:1.0", "localhost/web:1"))
        self.toml(self.commit)
        self.seen = []
        fake_run = self.m.system.run

        def run(*cmd, check=False, cwd=None, env=None):
            if cmd[:1] == ("git",) and "--short" not in cmd:
                self.m.system.calls.append(cmd)
                return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, env=env)
            if "podman" in cmd and "build" in cmd:
                ctxdir = Path(cmd[-1])
                self.seen = sorted(str(p.relative_to(ctxdir)) for p in ctxdir.rglob("*"))
            return fake_run(*cmd, check=check, cwd=cwd, env=env)

        self.m.system.run = run

    def toml(self, commit, extra=""):
        self.m.write("apps/web/app.toml", f'version = "1"\n[build]\nimage = "localhost/web:1"\n'
                     f'[build.source]\ngit = "{self.url}"\nref = "v1"\ncommit = "{commit}"\n{extra}')

    def test_deploy_builds_from_the_pinned_commit_without_git_metadata(self):
        quiet(apps.deploy, self.m.ctx, "web")
        self.assertIn("src/app.py", self.seen)
        self.assertIn("Containerfile", self.seen)
        self.assertFalse(any(p.startswith("src/.git") for p in self.seen))
        self.assertEqual(list(self.m.ctx.state.glob("build-web-*")), [])
        self.assertFalse((self.m.host / "apps/web/build/src").exists())

    def test_a_commit_that_does_not_match_the_ref_is_refused(self):
        self.toml("0" * 40)
        with self.assertRaisesRegex(Fail, "not the declared commit"):
            quiet(apps.deploy, self.m.ctx, "web")
        self.assertEqual(self.seen, [])

    def test_the_commit_is_part_of_the_hash(self):
        before = apps.declared(self.m.ctx, "web")["build_hash"]
        self.toml("1" * 40)
        self.assertNotEqual(before, apps.declared(self.m.ctx, "web")["build_hash"])

    def test_incomplete_or_unsafe_sources_are_denied(self):
        for extra, commit, msg in [("", "abc", "full 40-character"), ('dest = "../x"\n', self.commit, "relative path"),
                                   ('ssh_key = "/nonexistent/key"\n', self.commit, "does not exist")]:
            self.toml(commit, extra)
            with self.assertRaisesRegex(Fail, msg):
                quiet(apps.deploy, self.m.ctx, "web")


if __name__ == "__main__":
    unittest.main()
