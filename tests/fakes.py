"""A fake machine for tests: no command reaches the real system."""
import hashlib
import io
import subprocess
import tarfile
import tempfile
from pathlib import Path

from gatekeeper import policy
from gatekeeper.context import Context, System
from gatekeeper import units as units_mod


class FakeSystem(System):
    """Records commands and answers the few the gatekeeper reads back.

    `systemctl --user show -p MemoryMax --value <unit>` is computed from the unit files actually installed in the
    fake home (unit file, its .d/ drop-ins, or the Quadlet file), the way systemd would.
    """

    def __init__(self, ctx_home, outputs=None, have=()):
        self.home = Path(ctx_home)
        self.calls = []
        self.outputs = outputs or {}            # tuple(cmd prefix) -> stdout
        self.have = set(have)

    def which(self, name):
        return name in self.have

    def _memory_max(self, unit):
        sysdir, qdir = self.home / ".config/systemd/user", self.home / ".config/containers/systemd"
        texts = []
        if (sysdir / unit).exists():
            texts.append((sysdir / unit).read_text())
            texts += [f.read_text() for f in sorted((sysdir / f"{unit}.d").glob("*.conf"))]
        for f in qdir.glob("*") if qdir.exists() else []:
            if f.is_file() and units_mod.service_of(f.name) == unit:
                texts.append(f.read_text())
        values = [v for t in texts for s, k, v in units_mod.parse(t) if k == "MemoryMax"]
        return values[-1] if values else "infinity"

    def run(self, *cmd, check=False, cwd=None, env=None):
        self.calls.append(cmd)
        out = ""
        if cmd[:5] == ("systemctl", "--user", "show", "-p", "MemoryMax"):
            out = self._memory_max(cmd[-1])
        elif cmd[:3] == ("systemctl", "--user", "is-active"):
            out = "active"
        elif cmd[:1] == ("git",) and "rev-parse" in cmd and "--short" in cmd:
            out = "abc1234"
        else:
            for prefix, value in self.outputs.items():
                if cmd[:len(prefix)] == prefix:
                    out = value
        return subprocess.CompletedProcess(cmd, 0, out, "")


class Machine:
    """A temporary home and host directory, with helpers to write an instance and artifacts."""

    def __init__(self, host_toml='profile = "server"\n', **fake_kw):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.home, self.host = root / "home", root / "instance" / "hosts" / "box"
        self.home.mkdir()
        self.host.mkdir(parents=True)
        (self.host / "host.toml").write_text(host_toml)
        self.system = FakeSystem(self.home, **fake_kw)
        self.ctx = Context(self.host, home=self.home, system=self.system, policy=policy.load(self.host))

    def cleanup(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        p = self.host / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def artifact(self, name, files):
        """A tarball with a single top directory; returns (file:// URL template, sha256 of this version)."""
        version = files.pop("__version__")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for rel, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(f"{name}-{version}/{rel}")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        path = Path(self._tmp.name) / f"{name}-{version}.tar.gz"
        path.write_bytes(buf.getvalue())
        return f"file://{Path(self._tmp.name)}/{name}-{{version}}.tar.gz", hashlib.sha256(buf.getvalue()).hexdigest()
