"""Apps: deploy, bump, remove, status.

An app lives in <host>/apps/<app>/: app.toml (artifact and version, or nothing for third-party apps), unit
files of third-party apps, and <unit>.d/ drop-ins with what the host decides (MemoryMax, port, secrets).
An app with an artifact ships its own units in deploy/ inside the tarball.

An app with a [build] table is built on the host: apps/<app>/build/ is the build context (a Containerfile whose
base images are pinned by digest, plus any files it copies), and `deploy` builds the image tagged
[build].image (always localhost/...) when the context changed. The image carries the context's sha256 in the
label gatekeeper.build, so the same recipe is never rebuilt and a changed recipe is never left unbuilt.
"""
import difflib
import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import time
import tomllib
import urllib.request
from pathlib import Path

from . import units
from .context import Fail
from .policy import severity


def declared(ctx, app):
    f = ctx.apps_dir / app / "app.toml"
    if not f.is_file():
        raise Fail(f"{app}: no {f}")
    cfg = tomllib.loads(f.read_text())
    if "artifact" in cfg:
        cfg["url"] = cfg["artifact"].format(version=cfg.get("version", ""))
    if "build" in cfg:
        if "artifact" in cfg:
            raise Fail(f"{app}: app.toml has both an artifact and [build]; choose one")
        cfg["build_hash"] = build_hash(ctx, app)
    return cfg


def build_dir(ctx, app):
    return ctx.apps_dir / app / "build"


def build_hash(ctx, app):
    """sha256 of the build context: every file's path and bytes, in order."""
    h, d = hashlib.sha256(), build_dir(ctx, app)
    for p in sorted(x for x in d.rglob("*") if x.is_file()) if d.is_dir() else []:
        h.update(str(p.relative_to(d)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def containerfile_bases(text):
    """(image, stage name) of each FROM line of a Containerfile, continuation lines joined."""
    out = []
    for line in re.sub(r"\\\n", " ", text).splitlines():
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        words = [w for w in words[1:] if not w.startswith("--")]
        if words:
            out.append((words[0], words[2] if len(words) >= 3 and words[1].upper() == "AS" else None))
    return out


def installed(ctx, app):
    f = ctx.state / "installed" / f"{app}.json"
    return json.loads(f.read_text()) if f.exists() else None


def declared_apps(ctx):
    return sorted(p.parent.name for p in ctx.apps_dir.glob("*/app.toml"))


# ---------- rules checked before anything is installed ----------

def static_findings(ctx, app, files, cfg):
    """(severity, message) for an app's unit files (the artifact's and the host's)."""
    out = []

    def add(rule, msg):
        sev = severity(ctx.policy, rule)
        if sev != "off":
            out.append((sev, f"{app}: {msg}"))

    if "artifact" in cfg and (not cfg.get("version") or not re.fullmatch(r"[0-9a-f]{64}", cfg.get("sha256", ""))):
        add("artifact-pinned-by-hash", "app.toml with an artifact needs version and sha256")
    built = None
    if "build" in cfg:
        built = cfg["build"].get("image", "")
        if not re.fullmatch(r"localhost/[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+", built):
            out.append(("deny", f"{app}: [build].image must be localhost/<name>:<tag> (got {built!r})"))
        cf = build_dir(ctx, app) / "Containerfile"
        if not cf.is_file():
            out.append(("deny", f"{app}: [build] needs apps/{app}/build/Containerfile"))
        else:
            stages = set()
            for image, stage in containerfile_bases(cf.read_text()):
                if image not in stages and image != "scratch" and "@sha256:" not in image:
                    add("image-pinned-by-digest", f"build/Containerfile: base image not pinned by digest ({image})")
                if stage:
                    stages.add(stage)
    if not any(units.is_unit(p) for p in files):
        out.append(("deny", f"{app}: no unit files (.service, .container...)"))
    for p in files:
        if not units.is_unit(p):
            continue
        if not p.name.startswith(app):
            out.append(("deny", f"{app}: {p.name} must start with the app name"))
        if p.suffix != ".container":
            continue
        lines = units.parse(p.read_text())
        for extra in sorted((ctx.apps_dir / app / f"{p.name}.d").glob("*.conf")):
            lines += units.parse(extra.read_text())
        images = [v for s, k, v in lines if s == "Container" and k == "Image"]
        if not images or any("@sha256:" not in i and i != built for i in images):
            add("image-pinned-by-digest", f"{p.name}: image not pinned by digest (Image=...@sha256:...) "
                "nor built from apps/<app>/build/")
        for s, k, v in lines:
            if k == "PublishPort" and not v.startswith(("127.0.0.1:", "[::1]:")):
                add("listen-loopback-only", f"{p.name}: publishes beyond loopback ({v})")
            if k == "Network" and v == "host":
                add("container-host-network", f"{p.name}: uses the host network")
            if k == "PodmanArgs" and "--privileged" in v:
                add("container-privileged", f"{p.name}: asks for privileged mode")
            if k == "Volume" and ("docker.sock" in v or "podman.sock" in v):
                add("rootless-containers", f"{p.name}: mounts the container engine socket")
    return out


def secret_findings(ctx, app, cfg):
    names = cfg.get("secrets", [])
    if not names:
        return []
    f = ctx.secrets / f"{app}.env"
    if not f.exists():
        return [("deny", f"{app}: missing {f} (needs: {', '.join(names)}; values from the password manager)")]
    if f.stat().st_mode & 0o077:
        return [("deny", f"{app}: {f} must be mode 600")]
    # Only the names before '=' are read; values never leave the file.
    keys = {l.split("=", 1)[0].strip() for l in f.read_text().splitlines() if "=" in l and not l.lstrip().startswith("#")}
    missing = [n for n in names if n not in keys]
    return [("deny", f"{app}: {f} lacks {', '.join(missing)}")] if missing else []


# ---------- artifacts ----------

def download(ctx, url, sha=None):
    """Download into the cache and check sha256. Returns (path, sha256)."""
    cache = ctx.state / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    if sha and (cache / sha).exists():
        return cache / sha, sha
    h, tmp = hashlib.sha256(), cache / f"downloading-{os.getpid()}"
    with urllib.request.urlopen(url, timeout=60) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            h.update(chunk)
            f.write(chunk)
    real = h.hexdigest()
    if sha and real != sha:
        tmp.unlink()
        raise Fail(f"sha256 mismatch for {url}\n  expected {sha}\n  got      {real}")
    tmp.rename(cache / real)
    return cache / real, real


def extract(archive, dest):
    """Extract a tarball; a single top-level directory becomes the root."""
    tmp = Path(tempfile.mkdtemp(dir=dest.parent))
    with tarfile.open(archive) as t:
        t.extractall(tmp, filter="data")
    items = list(tmp.iterdir())
    root = items[0] if len(items) == 1 and items[0].is_dir() and not (tmp / "deploy").exists() else tmp
    root.rename(dest)
    if root != tmp:
        tmp.rmdir()


def prepare_artifact(ctx, app, cfg):
    """Ensure ~/apps/<app>/<version>/ and the `current` link. Returns the version's root."""
    base = ctx.artifacts / app
    base.mkdir(parents=True, exist_ok=True)
    root = base / cfg["version"]
    if not root.exists():
        archive, _ = download(ctx, cfg["url"], cfg["sha256"])
        extract(archive, root)
        step = root / "deploy" / "install"
        if step.exists():
            print(f"{app}: running deploy/install")
            r = ctx.system.run(str(step), cwd=root, env={**os.environ, "APP_DIR": str(root), "APP_NAME": app})
            if r.returncode:
                shutil.rmtree(root)
                raise Fail(f"{app}: deploy/install failed ({r.returncode})\n{r.stderr.strip()}")
    tmp = base / ".current"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(cfg["version"])
    os.replace(tmp, base / "current")
    return root


def build_image(ctx, app, cfg):
    """Build [build].image from apps/<app>/build/ unless an image with the same context hash exists."""
    b, want = cfg["build"], cfg["build_hash"]
    r = ctx.system.run("podman", "image", "inspect", "--format", '{{index .Labels "gatekeeper.build"}}', b["image"])
    if r.returncode == 0 and r.stdout.strip() == want:
        return
    d = build_dir(ctx, app)
    args = [a for k, v in sorted(b.get("args", {}).items()) for a in ("--build-arg", f"{k}={v}")]
    print(f"{app}: building {b['image']} from apps/{app}/build/ (MemoryMax {b.get('memory', '2G')}; "
          "this can take minutes)", flush=True)
    r = ctx.system.run("systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={b.get('memory', '2G')}",
                       "--", "podman", "build", "--label", f"gatekeeper.build={want}", "--label",
                       f"gatekeeper.app={app}", *args, "-t", b["image"], "-f", str(d / "Containerfile"), str(d))
    if r.returncode:
        tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-30:])
        raise Fail(f"{app}: build failed ({r.returncode}); nothing changed\n{tail}")


def unit_files(ctx, app, root):
    """The artifact's deploy/ units and the host's apps/<app>/ units (the host's win on a name clash)."""
    found = {}
    for folder in ([root / "deploy"] if root else []) + [ctx.apps_dir / app]:
        for p in sorted(folder.glob("*")):
            if p.is_file() and units.is_unit(p):
                found[p.name] = p
    return list(found.values())


def _copy(src, dest):
    (shutil.copytree if src.is_dir() else shutil.copyfile)(src, dest)


def _remove(path):
    path = Path(path)
    shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)


# ---------- commands ----------

def deploy(ctx, app, force=False):
    dirty = ctx.system.run("git", "-C", str(ctx.host_dir), "status", "--porcelain", "--", ".").stdout.strip()
    if dirty and not force:
        raise Fail(f"the instance has uncommitted changes; commit them (or use --force to test):\n{dirty}")
    cfg = declared(ctx, app)
    root = prepare_artifact(ctx, app, cfg) if "url" in cfg else None
    files = unit_files(ctx, app, root)
    findings = static_findings(ctx, app, files, cfg) + secret_findings(ctx, app, cfg)
    for sev, msg in findings:
        if sev == "warn":
            print(f"warning: {msg}")
    denied = [msg for sev, msg in findings if sev == "deny"]
    if denied:
        raise Fail("\n".join(["not deployed:"] + denied))
    if "build" in cfg:
        build_image(ctx, app, cfg)

    before = installed(ctx, app) or {"files": []}
    plan, services = [], []                      # plan: (source, destination) of each file or drop-in dir
    for p in files:
        kind = "quadlet" if p.suffix in units.QUADLET else "systemd"
        dropins = ctx.apps_dir / app / f"{p.name}.d"
        if kind == "quadlet" and dropins.is_dir():
            # Podman 4.9's Quadlet ignores drop-ins: install one file with the drop-ins appended. A repeated
            # section is valid, and the result is the same on versions that do read drop-ins.
            merged = ctx.state / "render" / app / p.name
            merged.parent.mkdir(parents=True, exist_ok=True)
            merged.write_text(p.read_text().rstrip() + "\n" + "".join(
                f"\n# {f.relative_to(ctx.apps_dir)}\n{f.read_text()}" for f in sorted(dropins.glob("*.conf"))))
            plan.append((merged, ctx.unit_dirs[kind] / p.name))
        else:
            plan.append((p, ctx.unit_dirs[kind] / p.name))
            if dropins.is_dir():
                plan.append((dropins, ctx.unit_dirs[kind] / f"{p.name}.d"))
        if p.suffix == ".timer" or (p.suffix in (".service", ".container") and "[Install]" in p.read_text()):
            services.append({"unit": p.name if p.suffix == ".timer" else units.service_of(p.name),
                             "quadlet": kind == "quadlet", "timer": p.suffix == ".timer"})
    new = [str(d) for _, d in plan]
    leaving = [Path(v) for v in set(before["files"]) - set(new)]

    # Swap the files keeping what was there (including what leaves), so validation sees only the new state
    # and a refused deploy leaves everything as it was.
    keep = Path(tempfile.mkdtemp(prefix="gatekeeper-"))
    kept = {}
    for i, dest in enumerate([d for _, d in plan] + leaving):
        if dest.exists():
            kept[dest] = keep / str(i)
            _copy(dest, kept[dest])
            _remove(dest)
    for src, dest in plan:
        dest.parent.mkdir(parents=True, exist_ok=True)
        _copy(src, dest)
    ctx.system.ctl("daemon-reload", check=True)

    # Memory limit: check the effective value (unit + drop-ins) before starting anything.
    limited = [units.service_of(p.name) for p in files if p.suffix in (".service", ".container")]
    unlimited = [u for u in limited
                 if ctx.system.ctl("show", "-p", "MemoryMax", "--value", u).stdout.strip() in ("", "infinity")]
    if unlimited and severity(ctx.policy, "service-memory-limit") == "deny":
        for _, dest in plan:
            _remove(dest)
        for dest, copy in kept.items():
            _copy(copy, dest)
        shutil.rmtree(keep)
        ctx.system.ctl("daemon-reload")
        raise Fail(f"{app}: no MemoryMax in {', '.join(unlimited)}; nothing changed")
    shutil.rmtree(keep)

    for old in leaving:
        if old.suffix != ".d":
            units.stop_and_disable(ctx.system, units.service_of(old.name))
    ctx.system.ctl("daemon-reload", check=True)

    for s in services:
        if s["timer"]:
            ctx.system.ctl("enable", "--now", s["unit"], check=True)
            continue
        if not s["quadlet"]:
            ctx.system.ctl("enable", s["unit"], check=True)
        ctx.system.ctl("restart", s["unit"], check=True)
    commit = ctx.system.run("git", "-C", str(ctx.host_dir), "rev-parse", "--short", "HEAD").stdout.strip() \
        or "(not a git repository)"
    (ctx.state / "installed").mkdir(parents=True, exist_ok=True)
    (ctx.state / "installed" / f"{app}.json").write_text(json.dumps(
        {"version": cfg.get("version"), "sha256": cfg.get("sha256"), "build": cfg.get("build_hash"), "instance": commit + ("+dirty" if dirty else ""),
         "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "files": new,
         "units": [units.service_of(p.name) for p in files], "limited": limited,
         "services": [s["unit"] for s in services]}, indent=1))
    for s in services:
        print(f"{s['unit']:40} {ctx.system.ctl('is-active', s['unit']).stdout.strip()}")
    print(f"{app} {cfg.get('version') or '(no artifact)'} deployed from instance commit {commit}")


def bump(ctx, app, version):
    f = ctx.apps_dir / app / "app.toml"
    cfg = declared(ctx, app)
    if "build" in cfg:
        raise Fail(f"{app}: built on the host; change the version in apps/{app}/build/ and app.toml, commit, "
                   f"then: gatekeeper deploy {app}")
    if "artifact" not in cfg:
        raise Fail(f"{app}: no artifact; edit the units in apps/{app}/ and commit")
    archive, sha = download(ctx, cfg["artifact"].format(version=version))
    with tempfile.TemporaryDirectory() as t:
        extract(archive, Path(t) / "new")
        old = ctx.artifacts / app / cfg["version"]
        if not old.exists():
            extract(download(ctx, cfg["url"], cfg["sha256"])[0], Path(t) / "old")
            old = Path(t) / "old"
        names = sorted({p.name for p in (old / "deploy").glob("*")} | {p.name for p in (Path(t) / "new/deploy").glob("*")})
        for n in names:
            a, b = old / "deploy" / n, Path(t) / "new/deploy" / n
            la = a.read_text().splitlines() if a.is_file() else []
            lb = b.read_text().splitlines() if b.is_file() else []
            for line in difflib.unified_diff(la, lb, f"{cfg['version']}/deploy/{n}", f"{version}/deploy/{n}", lineterm=""):
                print(line)
    text = f.read_text()
    text = re.sub(r'(?m)^version\s*=.*$', f'version = "{version}"', text)
    text = re.sub(r'(?m)^sha256\s*=.*$', f'sha256 = "{sha}"', text)
    f.write_text(text)
    print(f"\n{f}: version {cfg['version']} -> {version}, sha256 {sha}")
    print(f"Review the diff above, commit, then: gatekeeper deploy {app}")


def remove(ctx, app):
    st = installed(ctx, app)
    if not st:
        raise Fail(f"{app}: not installed")
    for u in st["units"]:
        units.stop_and_disable(ctx.system, u)
    for f in st["files"]:
        _remove(f)
    ctx.system.ctl("daemon-reload")
    (ctx.state / "installed" / f"{app}.json").unlink()
    shutil.rmtree(ctx.state / "render" / app, ignore_errors=True)
    print(f"{app}: units removed. Artifacts stay in {ctx.artifacts / app} and the app's data where it writes it; "
          f"delete them on purpose if you are not coming back. Remove apps/{app}/ from the instance in the same commit.")


def status(ctx):
    apps = declared_apps(ctx)
    for app in apps:
        cfg, st = declared(ctx, app), installed(ctx, app)
        states = " ".join(f"{s}={ctx.system.ctl('is-active', s).stdout.strip()}" for s in (st or {}).get("services", []))
        print(f"{app:20} declared={cfg.get('version') or '-':10} installed={(st or {}).get('version') or '-':10} "
              f"{states or '(not deployed)'}")
    if not apps:
        print("no apps in apps/")
