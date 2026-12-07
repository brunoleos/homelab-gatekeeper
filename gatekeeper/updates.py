"""updates: what is behind, read-only. Security first; each line says how the update enters (a commit or the system)."""
import json

from . import tools


def gather(ctx):
    sys_, out = ctx.system, []

    def add(area, what, how):
        out.append({"area": area, "what": what, "how": how})

    if sys_.which("apt"):
        lines = [l for l in sys_.run("apt", "list", "--upgradable").stdout.splitlines() if "/" in l]
        sec = [l.split("/")[0] for l in lines if "-security" in l]
        if lines:
            add("system", f"{len(lines)} package update(s), {len(sec)} security"
                + (f": {', '.join(sec[:8])}{'...' if len(sec) > 8 else ''}" if sec else ""), "sudo apt full-upgrade")
    elif sys_.which("rpm-ostree"):
        r = sys_.run("rpm-ostree", "upgrade", "--check")
        if r.returncode == 0 and "AvailableUpdate" in r.stdout:
            add("system", "a new OS image is available", "it is applied automatically; or rpm-ostree upgrade")
    elif sys_.which("dnf"):
        r = sys_.run("dnf", "check-update", "-q")
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        if r.returncode == 100 and lines:
            add("system", f"{len(lines)} package update(s)", "sudo dnf upgrade")

    prefix = ctx.state / "tools" / "npm"
    if (prefix / "package.json").exists() and sys_.which("npm"):
        r = sys_.run("npm", "outdated", "--json", cwd=prefix)
        for name, info in (json.loads(r.stdout or "{}") or {}).items():
            add("tool", f"npm {name}: {info.get('current')} -> {info.get('latest')}",
                "change the version in tools.toml, gatekeeper tools lock, commit, gatekeeper tools apply")
        r = sys_.run("npm", "audit", "--json", cwd=prefix)
        vulns = (json.loads(r.stdout or "{}").get("metadata") or {}).get("vulnerabilities") or {}
        high = vulns.get("high", 0) + vulns.get("critical", 0)
        if high:
            add("security", f"npm tools: {high} high/critical vulnerabilities in the locked tree",
                "bump the affected tools, re-lock and apply")
    if sys_.which("brew"):
        for line in sys_.run("brew", "outdated", "--verbose").stdout.splitlines():
            add("tool", f"brew {line.strip()}", "brew upgrade <formula>")
    if sys_.which("flatpak"):
        for line in sys_.run("flatpak", "remote-ls", "--updates", "--user", "--columns=application").stdout.splitlines():
            if line.strip():
                add("app", f"flatpak {line.strip()}", "flatpak update --user")
    if any(t["channel"] == "release" for t in tools.declared(ctx)):
        add("tool", "release-channel tools are pinned by hash: check their changelogs on a schedule",
            "bump version and sha256 in tools.toml, commit, apply")
    if sys_.which("skopeo"):
        qdir = ctx.unit_dirs["quadlet"]
        for f in sorted(qdir.glob("*.container")) if qdir.exists() else []:
            for line in f.read_text().splitlines():
                if line.startswith("Image=") and "@sha256:" in line and ":" in line.split("@")[0].rsplit("/", 1)[-1]:
                    ref, pinned = line[6:].split("@")
                    r = sys_.run("skopeo", "inspect", "--format", "{{.Digest}}", f"docker://{ref}")
                    if r.returncode == 0 and r.stdout.strip() and r.stdout.strip() != pinned:
                        add("image", f"{ref} moved past the pinned digest ({f.name})",
                            "pin the new digest in the unit (or gatekeeper bump), scan it, commit, deploy")
    else:
        add("image", "skopeo is not installed: image tags cannot be compared with the pinned digests",
            "install skopeo (system channel) to check image updates")
    return out


def main(ctx, as_json=False):
    items = gather(ctx)
    if as_json:
        print(json.dumps(items, indent=1))
        return 0
    for i in sorted(items, key=lambda i: ("security", "system", "image", "tool", "app").index(i["area"])):
        print(f"{i['area']:9} {i['what']}\n          how: {i['how']}")
    if not items:
        print("nothing behind")
    return 0
