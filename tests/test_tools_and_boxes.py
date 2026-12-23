import contextlib
import io
import json
import unittest

from fakes import Machine
from gatekeeper import boxes, tools
from gatekeeper.context import Fail


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        fn(*a)
    return out.getvalue()


class Tools(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.addCleanup(self.m.cleanup)

    def test_release_tool_is_checked_and_linked(self):
        url, sha = self.m.artifact("rg", {"__version__": "14.1", "rg": "#!/bin/sh\necho rg\n"})
        self.m.write("tools.toml", f'[[tool]]\nname = "rg"\nchannel = "release"\nversion = "14.1"\n'
                                   f'url = "{url}"\nsha256 = "{sha}"\n')
        quiet(tools.apply, self.m.ctx)
        link = self.m.home / ".local/bin/rg"
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve().read_text(), "#!/bin/sh\necho rg\n")

    def test_release_without_sha_is_refused(self):
        self.m.write("tools.toml", '[[tool]]\nname = "rg"\nchannel = "release"\nversion = "1"\nurl = "file:///x"\n')
        with self.assertRaisesRegex(Fail, "needs url and sha256"):
            quiet(tools.apply, self.m.ctx)

    def test_channel_outside_the_profile_is_refused(self):
        self.m.write("tools.toml", '[[tool]]\nname = "app"\nchannel = "flatpak"\npackage = "org.example.App"\n')
        with self.assertRaisesRegex(Fail, "not allowed by profile server"):
            quiet(tools.apply, self.m.ctx)

    def test_npm_refuses_when_the_lock_is_out_of_date(self):
        self.m.write("tools.toml", '[[tool]]\nname = "cli"\nchannel = "npm"\nversion = "1.0.0"\n')
        with self.assertRaisesRegex(Fail, "tools lock"):
            quiet(tools.apply, self.m.ctx)
        self.m.write("tools/npm/package.json", tools.npm_manifest(tools.declared(self.m.ctx)))
        self.m.write("tools/npm/package-lock.json", "{}")
        out = quiet(tools.apply, self.m.ctx, True)
        self.assertIn("cli@1.0.0", out)

    def test_npm_overrides_reach_the_manifest_and_invalidate_the_lock(self):
        tool = '[[tool]]\nname = "cli"\nchannel = "npm"\nversion = "1.0.0"\n'
        self.m.write("tools.toml", tool)
        before = tools.npm_manifest(tools.declared(self.m.ctx), tools.npm_overrides(self.m.ctx))
        self.assertNotIn("overrides", json.loads(before))
        self.m.write("tools/npm/package.json", before)
        self.m.write("tools/npm/package-lock.json", "{}")
        self.m.write("tools.toml", tool + '\n[npm.overrides]\ntar = "8.1.10"\n')
        with self.assertRaisesRegex(Fail, "tools lock"):
            quiet(tools.apply, self.m.ctx)
        after = tools.npm_manifest(tools.declared(self.m.ctx), tools.npm_overrides(self.m.ctx))
        self.assertEqual(json.loads(after)["overrides"], {"tar": "8.1.10"})
        self.m.write("tools/npm/package.json", after)
        self.assertIn("cli@1.0.0", quiet(tools.apply, self.m.ctx, True))

    def test_a_file_in_the_way_is_never_overwritten(self):
        url, sha = self.m.artifact("rg", {"__version__": "1", "rg": "x"})
        self.m.write("tools.toml", f'[[tool]]\nname = "rg"\nchannel = "release"\nversion = "1"\n'
                                   f'url = "{url}"\nsha256 = "{sha}"\n')
        (self.m.home / ".local/bin").mkdir(parents=True)
        (self.m.home / ".local/bin/rg").write_text("hand-installed")
        with self.assertRaisesRegex(Fail, "not a link"):
            quiet(tools.apply, self.m.ctx)


class Boxes(unittest.TestCase):
    def test_floating_images_are_flagged(self):
        self.assertTrue(boxes.findings({"name": "dev", "image": "registry.fedoraproject.org/fedora-toolbox"}))
        self.assertTrue(boxes.findings({"name": "dev", "image": "ghcr.io/ublue-os/bluefin-cli:latest"}))
        self.assertFalse(boxes.findings({"name": "dev", "image": "registry.fedoraproject.org/fedora-toolbox:41"}))

    def test_declared_boxes_are_read_from_assemble_files(self):
        m = Machine(host_toml='profile = "immutable-desktop"\n')
        self.addCleanup(m.cleanup)
        m.write("boxes/dev.ini", "[dev]\nimage=registry.fedoraproject.org/fedora-toolbox:41\n"
                                 "additional_packages=gcc make\n")
        self.assertEqual([b["name"] for b in boxes.declared(m.ctx)], ["dev"])


if __name__ == "__main__":
    unittest.main()
