"""check: the machine against the instance.

strict mode: anything running that is not declared is a violation.
inventory mode: declared things are enforced; the rest is counted as unmanaged (see `gatekeeper inventory`).
A listener beyond loopback is never silent: a violation in strict mode, a warning in inventory mode.
"""
import fnmatch
import json
import os
import re

from . import apps, units
from .policy import severity


def loaded_units(ctx):
    """User units from ~/.config, the Quadlet generator, or transient (systemd-run), with what matters."""
    lines = ctx.system.ctl("list-units", "--all", "--plain", "--no-legend",
                           "--type=service,timer,socket,path").stdout.splitlines()
    names = [l.split()[0] for l in lines if l.strip()]
    sysdir = ctx.unit_dirs["systemd"]
    if sysdir.is_dir():
        names += [p.name for p in sysdir.iterdir() if p.is_file() and units.is_unit(p) and "@." not in p.name]
    names = sorted({n for n in names if not n.startswith("●")})
    if not names:
        return []
    out = ctx.system.ctl("show", "-p", "Id,FragmentPath,Transient,MemoryMax,ActiveState", *names).stdout
    generator = f"/run/user/{os.getuid()}/systemd/generator"
    found = []
    for block in out.strip().split("\n\n"):
        d = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        frag = d.get("FragmentPath", "")
        if d.get("Transient") == "yes" or frag.startswith((str(ctx.home), generator)):
            found.append(d)
    return found


def listeners(ctx):
    """(proto, local address, port, interface, process) of every socket listening beyond loopback.

    The process name comes from `ss -p` and is only known for the user's own processes ("" otherwise).
    """
    found = []
    for line in ctx.system.run("ss", "-H", "-ltnup").stdout.splitlines():
        c = line.split()
        if len(c) < 5:
            continue
        proto, local = c[0], c[4]
        host, _, port = local.rpartition(":")
        iface = host.split("%")[1] if "%" in host else ""
        addr = host.split("%")[0].strip("[]")
        if addr.startswith("127.") or addr == "::1" or iface == "lo":
            continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        found.append((proto, local, port, iface, m.group(1) if m else ""))
    return found


def listener_allowed(pol, proto, port, iface, process=""):
    """allow entries: "<proto>/<port>", "iface:<name>" or "process:<name>/<proto>" (any port of that process)."""
    allow = pol["listeners"]
    return (f"{proto}/{port}" in allow or bool(iface and f"iface:{iface}" in allow)
            or bool(process and f"process:{process}/{proto}" in allow))


def managed_units(ctx):
    """Units the gatekeeper installed for declared apps, and those that must have a memory limit."""
    managed, limited = set(), set()
    for app in apps.declared_apps(ctx):
        st = apps.installed(ctx, app)
        if st:
            managed |= set(st["units"])
            limited |= set(st["limited"])
    return managed, limited


def classify_unit(ctx, name, managed):
    pol = ctx.policy
    if name in managed:
        return "managed"
    if any(fnmatch.fnmatch(name, p) for p in pol["platform"]["units"]):
        return "platform"
    if any(fnmatch.fnmatch(name, p) for p in pol["tolerated"]["units"]):
        return "tolerated"
    return "unmanaged"


def check(ctx, quiet=False):
    pol, strict = ctx.policy, ctx.policy["mode"] == "strict"
    violations, warnings, unmanaged = [], [], 0

    def report(rule, msg, force_warn=False):
        sev = severity(pol, rule)
        if sev == "off":
            return
        (warnings if sev == "warn" or force_warn else violations).append(msg)

    for app in apps.declared_apps(ctx):
        cfg, st = apps.declared(ctx, app), apps.installed(ctx, app)
        # With an artifact, units come from it: without the extracted version only apps/<app>/ can be checked.
        root = ctx.artifacts / app / str(cfg.get("version")) if "artifact" in cfg else None
        has_root = bool(root and root.exists())
        for sev, msg in apps.static_findings(ctx, app, apps.unit_files(ctx, app, root if has_root else None), cfg):
            if "no unit files" in msg and "artifact" in cfg and not has_root:
                continue
            (violations if sev == "deny" else warnings).append(msg)
        if not st:
            warnings.append(f"{app}: declared but not deployed (gatekeeper deploy {app})")
            continue
        violations += [msg for _, msg in apps.secret_findings(ctx, app, cfg)]
        if st.get("version") != cfg.get("version") or st.get("sha256") != cfg.get("sha256"):
            violations.append(f"{app}: installed {st.get('version')}, declared {cfg.get('version')}")
        elif "build" in cfg and st.get("build") != cfg["build_hash"]:
            violations.append(f"{app}: apps/{app}/build/ changed since the last deploy (gatekeeper deploy {app})")
    for f in (ctx.state / "installed").glob("*.json"):
        if f.stem not in apps.declared_apps(ctx):
            violations.append(f"{f.stem}: installed by the gatekeeper but not in apps/ (gatekeeper remove {f.stem})")

    managed, limited = managed_units(ctx)
    for u in loaded_units(ctx):
        name = u["Id"]
        if u.get("Transient") == "yes":
            if u.get("ActiveState") == "failed":
                warnings.append(f"{name}: failed transient unit (systemctl --user reset-failed {name})")
            continue
        kind = classify_unit(ctx, name, managed)
        if kind == "unmanaged":
            if strict:
                violations.append(f"{name}: unit not declared in the instance ({u.get('FragmentPath')})")
            else:
                unmanaged += 1
        if u.get("MemoryMax") in ("", "infinity") and name.endswith(".service"):
            if name in limited:
                report("service-memory-limit", f"{name}: no MemoryMax")
            elif kind == "platform" and not any(fnmatch.fnmatch(name, p) for p in pol["platform"]["unlimited-memory"]):
                warnings.append(f"{name}: no MemoryMax")

    for proto, local, port, iface, process in listeners(ctx):
        if not listener_allowed(pol, proto, port, iface, process):
            report("listen-loopback-only", f"{proto} {local}: listens beyond loopback and is not declared "
                   "in host.toml [listeners]", force_warn=not strict)

    if ctx.system.which("docker"):
        running = ctx.system.run("docker", "ps", "-q").stdout.split()
        if running:
            report("rootless-containers", f"docker: {len(running)} container(s) running; containers run rootless "
                   "in Podman as Quadlet units", force_warn=not strict)
    if ctx.system.which("podman"):
        for c in json.loads(ctx.system.run("podman", "ps", "--format", "json").stdout or "[]"):
            if "PODMAN_SYSTEMD_UNIT" not in (c.get("Labels") or {}):
                if strict:
                    violations.append(f"podman: container {c.get('Names')} is not run by a Quadlet unit")
                else:
                    unmanaged += 1
    if (ctx.home / ".oci").exists() or ctx.system.which("oci") or (ctx.home / ".aws/credentials").exists():
        report("cloud-credentials-on-host", "cloud provider credentials or CLI on the host widen the blast radius")

    for x in violations:
        print(f"VIOLATION  {x}")
    for x in warnings:
        print(f"warning    {x}")
    if unmanaged:
        print(f"unmanaged  {unmanaged} item(s) not declared (inventory mode): see `gatekeeper inventory`")
    if not quiet and not violations and not warnings:
        print("everything matches the instance")
    return 1 if violations else 0
