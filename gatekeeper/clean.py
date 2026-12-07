"""clean --plan: what can be deleted, with sizes and the command to do it. It never deletes anything itself."""
import json
import os
import re
from pathlib import Path

from . import apps, tools

STALE_VENV = re.compile(r"\.(old|bak|antigo|backup)[-.]?", re.I)


def size(path):
    path = Path(path)
    if not path.exists():
        return 0
    if path.is_file() or path.is_symlink():
        return path.lstat().st_size
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _parse_size(text):
    """Docker prints sizes as '2.8GB (100%)'."""
    m = re.match(r"([\d.]+)\s*([kKMGT]?B)", text or "")
    if not m:
        return 0
    return int(float(m.group(1)) * {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)])


def plan(ctx):
    sys_, out = ctx.system, []

    def add(what, path_or_bytes, command):
        n = path_or_bytes if isinstance(path_or_bytes, int) else size(path_or_bytes)
        if n:
            out.append({"what": what, "bytes": n, "command": command})

    # Old artifact versions: keep the current one and the previous one (the rollback window).
    for base in sorted(ctx.artifacts.iterdir()) if ctx.artifacts.exists() else []:
        current = (base / "current").resolve().name if (base / "current").exists() else None
        versions = sorted((p for p in base.iterdir() if p.is_dir() and not p.is_symlink()),
                          key=lambda p: p.stat().st_mtime)
        older = [v for v in versions if v.name != current]
        for v in older[:-1]:
            add(f"old artifact {base.name} {v.name}", v, f"rm -r {v}")

    # Downloads cached but no longer referenced by any declared app or tool.
    referenced = {apps.declared(ctx, a).get("sha256") for a in apps.declared_apps(ctx)}
    referenced |= {t.get("sha256") for t in tools.declared(ctx)}
    cache = ctx.state / "cache"
    for f in sorted(cache.iterdir()) if cache.exists() else []:
        if f.name not in referenced:
            add(f"unreferenced download {f.name[:12]}", f, f"rm {f}")
    for d in sorted((ctx.state / "render").iterdir()) if (ctx.state / "render").exists() else []:
        if d.name not in apps.declared_apps(ctx):
            add(f"render leftovers of removed app {d.name}", d, f"rm -r {d}")

    venvs = ctx.home / ".venvs"
    for d in sorted(venvs.iterdir()) if venvs.exists() else []:
        if d.is_dir() and STALE_VENV.search(d.name):
            add(f"stale venv {d.name}", d, f"rm -r {d}")

    for name, path in (("npm cache", ".npm/_cacache"), ("pip cache", ".cache/pip"), ("uv cache", ".cache/uv"),
                       ("Homebrew downloads", ".cache/Homebrew")):
        add(name, ctx.home / path, {"npm cache": "npm cache clean --force", "pip cache": "rm -r ~/.cache/pip",
                                    "uv cache": "uv cache clean", "Homebrew downloads": "brew cleanup"}[name])

    if sys_.which("podman"):
        r = sys_.run("podman", "system", "df", "--format", "json")
        for row in json.loads(r.stdout or "[]"):
            n = row.get("Reclaimable") or row.get("RawReclaimable")
            if isinstance(n, int) and n and row.get("Type") in ("Images", "Containers", "Local Volumes"):
                cmd = {"Images": "podman image prune -a", "Containers": "podman container prune",
                       "Local Volumes": "podman volume prune"}[row["Type"]]
                add(f"podman {row['Type'].lower()} (reclaimable)", n, cmd)

    if sys_.which("docker"):
        r = sys_.run("docker", "system", "df", "--format", "{{json .}}")
        for line in r.stdout.splitlines():
            row = json.loads(line)
            n = _parse_size(row.get("Reclaimable", ""))
            if n and row.get("Type") in ("Images", "Containers", "Local Volumes", "Build Cache"):
                cmd = {"Images": "docker image prune -a", "Containers": "docker container prune",
                       "Local Volumes": "docker volume prune", "Build Cache": "docker builder prune"}[row["Type"]]
                add(f"docker {row['Type'].lower()} (reclaimable)", n, cmd)

    failed = [l.split()[0] for l in sys_.ctl("list-units", "--state=failed", "--plain", "--no-legend").stdout.splitlines()
              if l.strip()]
    for u in failed:
        if u.startswith("run-"):
            out.append({"what": f"failed transient unit {u}", "bytes": 0, "command": f"systemctl --user reset-failed {u}"})
    return out


def main(ctx, as_json=False):
    items = plan(ctx)
    if as_json:
        print(json.dumps(items, indent=1))
        return 0
    for i in sorted(items, key=lambda i: -i["bytes"]):
        print(f"{human(i['bytes']):>8}  {i['what']}\n          {i['command']}")
    print(f"\n{human(sum(i['bytes'] for i in items))} reclaimable in {len(items)} item(s). "
          "Nothing was deleted: run the commands you approve.")
    return 0
