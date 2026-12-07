"""backup: restic, declared in <host>/backup.toml.

    repository = "sftp:backup@example-host:/srv/restic/this-host"
    password-file = "~/.config/gatekeeper/secrets/restic-password"    # mode 600
    env-file = "~/.config/gatekeeper/secrets/restic.env"             # optional: backend credentials, mode 600
    paths = ["~/data"]
    exclude = ["**/cache"]
    before = ["sqlite3 ~/data/app.db '.backup ~/data/app.db.snapshot'"]   # consistent dumps, run first
    schedule = "daily"                                                # daily | weekly: how old is too old
    keep = { daily = 7, weekly = 4, monthly = 6 }
    prune = true                                                      # false for append-only repositories
"""
import hashlib
import json
import os
import random
import re
import tempfile
import time
import tomllib
from datetime import datetime
from pathlib import Path

from .context import Fail

MAX_AGE = {"daily": 26 * 3600, "weekly": 8 * 86400}


def config(ctx):
    f = ctx.host_dir / "backup.toml"
    if not f.exists():
        raise Fail(f"no {f}: declare what to back up first (see references/maintenance.md)")
    cfg = tomllib.loads(f.read_text())
    for key in ("repository", "password-file", "paths"):
        if not cfg.get(key):
            raise Fail(f"backup.toml: {key} is required")
    for key in ("password-file", "env-file"):
        if cfg.get(key):
            p = Path(cfg[key]).expanduser()
            if not p.exists():
                raise Fail(f"backup.toml: {key} {p} does not exist (values come from the password manager)")
            if p.stat().st_mode & 0o077:
                raise Fail(f"backup.toml: {p} must be mode 600")
    if not ctx.system.which("restic"):
        raise Fail("restic is not installed: declare it in tools.toml (release channel) or the system channel")
    return cfg


def _env(cfg):
    env = {**os.environ, "RESTIC_REPOSITORY": cfg["repository"],
           "RESTIC_PASSWORD_FILE": str(Path(cfg["password-file"]).expanduser())}
    if cfg.get("env-file"):
        for line in Path(cfg["env-file"]).expanduser().read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"')
    return env


def _restic(ctx, cfg, *args, check=True):
    r = ctx.system.run("restic", *args, env=_env(cfg))
    if check and r.returncode:
        raise Fail(f"restic {args[0]} failed:\n{r.stderr.strip()}")
    return r


def init(ctx):
    cfg = config(ctx)
    if _restic(ctx, cfg, "cat", "config", check=False).returncode == 0:
        print("the repository already exists")
        return
    _restic(ctx, cfg, "init")
    print("repository created; keep its password in the password manager: without it the backups are unreadable")


def run(ctx):
    cfg = config(ctx)
    for cmd in cfg.get("before", []):
        r = ctx.system.run("bash", "-c", cmd)
        if r.returncode:
            raise Fail(f"before-command failed, no backup taken: {cmd}\n{r.stderr.strip()}")
    paths = [str(Path(p).expanduser()) for p in cfg["paths"]]
    excludes = [a for e in cfg.get("exclude", []) for a in ("--exclude", e)]
    _restic(ctx, cfg, "backup", "--tag", "gatekeeper", *excludes, *paths)
    if cfg.get("prune", True):
        keep = cfg.get("keep", {"daily": 7, "weekly": 4, "monthly": 6})
        args = [a for k, v in keep.items() for a in (f"--keep-{k}", str(v))]
        _restic(ctx, cfg, "forget", "--prune", "--tag", "gatekeeper", *args)
    print(f"backup done: {', '.join(paths)}")


def _latest(ctx, cfg):
    snaps = json.loads(_restic(ctx, cfg, "snapshots", "--json", "--latest", "1").stdout or "[]")
    if not snaps:
        raise Fail("no snapshots yet: run `gatekeeper backup run`")
    return snaps[-1]


def _when(snap):
    """restic writes nanoseconds (2026-12-07T21:03:04.123456789+00:00); Python reads up to microseconds."""
    t = re.sub(r"(\.\d{6})\d+", r"\1", snap["time"]).replace("Z", "+00:00")
    return datetime.fromisoformat(t).timestamp()


def check(ctx):
    cfg = config(ctx)
    snap = _latest(ctx, cfg)
    age = time.time() - _when(snap)
    limit = MAX_AGE.get(cfg.get("schedule", "daily"), MAX_AGE["daily"])
    status = 0
    if age > limit:
        print(f"STALE   last snapshot is {age / 3600:.0f} h old (schedule {cfg.get('schedule', 'daily')})")
        status = 1
    else:
        print(f"ok      last snapshot {snap['short_id']} is {age / 3600:.1f} h old")
    r = _restic(ctx, cfg, "check", "--read-data-subset=5%", check=False)
    if r.returncode:
        print(f"BROKEN  restic check failed:\n{r.stderr.strip()}")
        return 1
    print("ok      repository structure and a 5% sample of the data verified")
    return status


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def restore_test(ctx, sample=20):
    cfg = config(ctx)
    snap = _latest(ctx, cfg)
    when = _when(snap)
    lines = _restic(ctx, cfg, "ls", "--json", snap["id"]).stdout.splitlines()
    files = [json.loads(l)["path"] for l in lines if '"type":"file"' in l.replace(" ", "")]
    # Only files unchanged since the snapshot can be compared with the live copy.
    stable = [f for f in files if Path(f).exists() and Path(f).stat().st_mtime <= when]
    if not stable:
        raise Fail("no file in the latest snapshot is unchanged on disk; nothing to compare")
    chosen = random.Random(snap["id"]).sample(stable, min(sample, len(stable)))
    with tempfile.TemporaryDirectory(prefix="gatekeeper-restore-") as tmp:
        includes = [a for f in chosen for a in ("--include", f)]
        started = time.time()
        _restic(ctx, cfg, "restore", snap["id"], "--target", tmp, *includes)
        bad = [f for f in chosen if not (Path(tmp) / f.lstrip("/")).exists()
               or _sha(Path(tmp) / f.lstrip("/")) != _sha(f)]
        took = time.time() - started
    if bad:
        print(f"FAILED  {len(bad)} of {len(chosen)} restored files differ from the originals:")
        for f in bad:
            print(f"        {f}")
        return 1
    print(f"ok      {len(chosen)} files restored from {snap['short_id']} and identical to the originals ({took:.1f} s)")
    return 0
