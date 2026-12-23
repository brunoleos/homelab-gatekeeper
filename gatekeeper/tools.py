"""Command-line tools declared in <host>/tools.toml, by channel.

    [[tool]]
    name = "some-cli"        # the command it provides (or `bin = [...]` for several)
    channel = "npm"          # npm | uv | pipx | release | brew | flatpak | appimage
    package = "some-cli"     # npm/uv/pipx package, brew formula, flatpak app id (defaults to name)
    version = "1.2.3"        # exact; brew cannot pin and warns
    url = "...{version}..."  # release/appimage: download URL
    sha256 = "..."           # release/appimage: required
    path = "dir/some-cli"    # release: the executable inside the archive (defaults to name)

    [npm.overrides]          # npm: replaces a transitive dependency (npm's `overrides`), for a fix that the
    tar = "8.1.10"           # tool itself has not picked up yet; drop it when the tool does

`tools apply` never edits the instance: npm needs <host>/tools/npm/package.json and package-lock.json,
written by `tools lock` and committed.
"""
import json
import os
import shutil
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

from . import apps
from .context import Fail

# Tool channel -> the policy channel that must be allowed in the host's profile.
POLICY_CHANNEL = {"npm": "ecosystem", "uv": "ecosystem", "pipx": "ecosystem", "release": "ecosystem",
                  "brew": "brew", "flatpak": "flatpak", "appimage": "appimage"}


def declared(ctx):
    f = ctx.host_dir / "tools.toml"
    tools = tomllib.loads(f.read_text()).get("tool", []) if f.exists() else []
    for t in tools:
        t.setdefault("package", t["name"])
        t.setdefault("bin", [t["name"]])
        if t.get("channel") not in POLICY_CHANNEL:
            raise Fail(f"tools.toml: {t['name']}: unknown channel {t.get('channel')!r}")
    return tools


def _allowed(ctx, tool):
    ch = POLICY_CHANNEL[tool["channel"]]
    kinds = [k for k, chans in ctx.policy["channels"].items() if ch in chans]
    if not kinds:
        raise Fail(f"{tool['name']}: channel {tool['channel']} ({ch}) is not allowed by profile {ctx.policy['profile']}")


def _link(ctx, target, name):
    ctx.bin_dir.mkdir(parents=True, exist_ok=True)
    link = ctx.bin_dir / name
    if link.exists() and not link.is_symlink():
        raise Fail(f"{link} exists and is not a link; move it away first")
    tmp = ctx.bin_dir / f".{name}.gatekeeper"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target)
    os.replace(tmp, link)


# ---------- npm: one prefix, one lockfile committed in the instance ----------

def npm_overrides(ctx):
    f = ctx.host_dir / "tools.toml"
    return tomllib.loads(f.read_text()).get("npm", {}).get("overrides", {}) if f.exists() else {}


def npm_manifest(tools, overrides=None):
    deps = {t["package"]: t["version"] for t in tools if t["channel"] == "npm"}
    manifest = {"name": "gatekeeper-tools", "private": True, "dependencies": dict(sorted(deps.items()))}
    if overrides:
        manifest["overrides"] = overrides
    return json.dumps(manifest, indent=2) + "\n"


def lock(ctx):
    tools = declared(ctx)
    d = ctx.host_dir / "tools" / "npm"
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text(npm_manifest(tools, npm_overrides(ctx)))
    ctx.system.run("npm", "install", "--package-lock-only", "--no-audit", "--no-fund", cwd=d, check=True)
    print(f"wrote {d}/package.json and package-lock.json: review and commit them")


def _apply_npm(ctx, tools, dry):
    npm = [t for t in tools if t["channel"] == "npm"]
    if not npm:
        return
    src = ctx.host_dir / "tools" / "npm"
    if not (src / "package-lock.json").exists() or (src / "package.json").read_text() != npm_manifest(
            tools, npm_overrides(ctx)):
        raise Fail("npm tools changed: run `gatekeeper tools lock` and commit tools/npm/")
    if dry:
        print(f"npm: {', '.join(t['package'] + '@' + t['version'] for t in npm)}")
        return
    prefix = ctx.state / "tools" / "npm"
    prefix.mkdir(parents=True, exist_ok=True)
    for f in ("package.json", "package-lock.json"):
        shutil.copyfile(src / f, prefix / f)
    ctx.system.run("npm", "ci", "--no-audit", "--no-fund", cwd=prefix, check=True)
    for t in npm:
        for b in t["bin"]:
            _link(ctx, prefix / "node_modules" / ".bin" / b, b)
        print(f"npm: {t['package']}@{t['version']}")


# ---------- release and appimage: a file checked by sha256 ----------

def _apply_file(ctx, t, dry):
    if not t.get("url") or not t.get("sha256"):
        raise Fail(f"{t['name']}: {t['channel']} needs url and sha256")
    dest = ctx.state / "tools" / t["name"] / t["version"]
    if dry:
        print(f"{t['channel']}: {t['name']} {t['version']}")
        return
    if not dest.exists():
        archive, _ = apps.download(ctx, t["url"].format(version=t["version"]), t["sha256"])
        tmp = Path(tempfile.mkdtemp(dir=dest.parent if dest.parent.exists() else None))
        if tarfile.is_tarfile(archive):
            with tarfile.open(archive) as tf:
                tf.extractall(tmp, filter="data")
        elif zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as zf:
                zf.extractall(tmp)
        else:
            shutil.copyfile(archive, tmp / t["name"])
        # Most release archives wrap everything in one top directory: that directory becomes the root.
        items = list(tmp.iterdir())
        root = items[0] if len(items) == 1 and items[0].is_dir() else tmp
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(root), dest)
        if root != tmp:
            tmp.rmdir()
    exe = dest / t.get("path", t["name"])
    if not exe.exists():
        raise Fail(f"{t['name']}: {exe.relative_to(dest)} not found in the download; set `path`")
    exe.chmod(0o755)
    _link(ctx, exe, t["bin"][0])
    print(f"{t['channel']}: {t['name']} {t['version']}")


# ---------- package managers ----------

def _apply_manager(ctx, t, dry):
    ch, pkg, ver = t["channel"], t["package"], t.get("version")
    tool_cmd = {"uv": "uv", "pipx": "pipx", "brew": "brew", "flatpak": "flatpak"}[ch]
    if not ctx.system.which(tool_cmd):
        raise Fail(f"{t['name']}: channel {ch} needs `{tool_cmd}`, which is not installed")
    if ch == "brew" and ver:
        print(f"warning: {t['name']}: Homebrew cannot pin {ver}; it installs the current formula")
    if dry:
        print(f"{ch}: {pkg} {ver or ''}".rstrip())
        return
    if ch == "uv":
        cmd = ["uv", "tool", "install", "--force", f"{pkg}=={ver}"]
    elif ch == "pipx":
        cmd = ["pipx", "install", "--force", f"{pkg}=={ver}"]
    elif ch == "brew":
        if ctx.system.run("brew", "list", "--versions", pkg).returncode == 0:
            print(f"brew: {pkg} already installed")
            return
        cmd = ["brew", "install", pkg]
    else:
        cmd = ["flatpak", "install", "--user", "-y", "--noninteractive", t.get("remote", "flathub"), pkg]
    ctx.system.run(*cmd, check=True)
    print(f"{ch}: {pkg} {ver or ''}".rstrip())


def apply(ctx, dry=False):
    tools = declared(ctx)
    for t in tools:
        _allowed(ctx, t)
    _apply_npm(ctx, tools, dry)
    for t in tools:
        if t["channel"] in ("release", "appimage"):
            _apply_file(ctx, t, dry)
        elif t["channel"] != "npm":
            _apply_manager(ctx, t, dry)
    if not tools:
        print("no tools in tools.toml")
