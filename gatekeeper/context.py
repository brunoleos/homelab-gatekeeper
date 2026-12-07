"""Paths, policy and the boundary with the machine.

Everything that runs a command goes through `System`, so tests replace it with a fake and never touch the
real machine. `Context` bundles the host directory of the instance, the user's paths and the merged policy.
"""
import os
import shutil
import socket
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import policy as policy_mod


class Fail(Exception):
    """A refusal or error the CLI prints and turns into exit code 1."""


class System:
    def run(self, *cmd, check=False, cwd=None, env=None):
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, env=env)
        if check and r.returncode:
            raise Fail(f"command failed: {' '.join(cmd)}\n{r.stderr.strip()}")
        return r

    def which(self, name):
        return shutil.which(name) is not None

    def ctl(self, *args, check=False):
        return self.run("systemctl", "--user", *args, check=check)


@dataclass
class Context:
    host_dir: Path
    home: Path = field(default_factory=Path.home)
    system: System = field(default_factory=System)
    policy: dict = None

    def __post_init__(self):
        self.host_dir = Path(self.host_dir)
        if self.policy is None:
            self.policy = policy_mod.load(self.host_dir)

    @property
    def apps_dir(self):
        return self.host_dir / "apps"

    @property
    def state(self):
        return self.home / ".local/share/gatekeeper"

    @property
    def artifacts(self):
        return self.home / "apps"

    @property
    def secrets(self):
        return self.home / ".config/gatekeeper/secrets"

    @property
    def bin_dir(self):
        return self.home / ".local/bin"

    @property
    def unit_dirs(self):
        return {"systemd": self.home / ".config/systemd/user", "quadlet": self.home / ".config/containers/systemd"}


def find_host_dir(explicit=None, cwd=None, home=None):
    """--host-dir, then $GATEKEEPER_HOST_DIR, then ~/.config/gatekeeper/config.toml, then hosts/<hostname>/
    in the git repository around the current directory."""
    home = Path(home or Path.home())
    if explicit:
        return Path(explicit).expanduser()
    if os.environ.get("GATEKEEPER_HOST_DIR"):
        return Path(os.environ["GATEKEEPER_HOST_DIR"]).expanduser()
    cfg = home / ".config/gatekeeper/config.toml"
    if cfg.exists():
        data = tomllib.loads(cfg.read_text())
        if data.get("host_dir"):
            return Path(data["host_dir"]).expanduser()
    name = socket.gethostname().split(".")[0]
    d = Path(cwd or Path.cwd()).resolve()
    for p in [d, *d.parents]:
        if (p / "hosts" / name / "host.toml").exists():
            return p / "hosts" / name
    raise Fail("no host directory: pass --host-dir, set GATEKEEPER_HOST_DIR, or set host_dir in "
               f"{cfg} (a directory with host.toml)")
