"""inventory: everything on the machine, by category, each item marked managed, platform, tolerated or unmanaged."""
import json

from . import boxes, check, tools


def _status(name, declared, tolerated):
    if name in declared:
        return "managed"
    if name in tolerated:
        return "tolerated"
    return "unmanaged"


def gather(ctx):
    sys_, pol = ctx.system, ctx.policy
    items = []

    def add(category, name, detail, status):
        items.append({"category": category, "name": name, "detail": detail, "status": status})

    managed, _ = check.managed_units(ctx)
    for u in check.loaded_units(ctx):
        if u.get("Transient") != "yes":
            add("unit", u["Id"], u.get("ActiveState", ""), check.classify_unit(ctx, u["Id"], managed))

    if sys_.which("podman"):
        for c in json.loads(sys_.run("podman", "ps", "-a", "--format", "json").stdout or "[]"):
            unit = (c.get("Labels") or {}).get("PODMAN_SYSTEMD_UNIT")
            name = ",".join(c.get("Names") or [])
            add("container", name, c.get("Image", ""), "managed" if unit in managed else "unmanaged")
    if sys_.which("docker"):
        for line in sys_.run("docker", "ps", "-a", "--format", "{{.Names}} {{.Image}}").stdout.splitlines():
            name, _, image = line.partition(" ")
            add("container", f"docker:{name}", image, "unmanaged")

    for proto, local, port, iface, process in check.listeners(ctx):
        add("listener", f"{proto} {local}", process or iface, "managed"
            if check.listener_allowed(pol, proto, port, iface, process)
            else "unmanaged")

    declared_tools = {b for t in tools.declared(ctx) for b in t["bin"]} | {t["package"] for t in tools.declared(ctx)}
    tolerated = set(pol["tolerated"]["tools"])
    # A command linked into the instance repository was installed by one of its platform utilities.
    top = sys_.run("git", "-C", str(ctx.host_dir), "rev-parse", "--show-toplevel").stdout.strip()
    instance_root = str(top or ctx.host_dir.resolve())
    if ctx.bin_dir.is_dir():
        for p in sorted(ctx.bin_dir.iterdir()):
            target = str(p.resolve()) if p.is_symlink() else "file"
            status = "platform" if target.startswith(instance_root + "/") else _status(p.name, declared_tools, tolerated)
            add("tool", p.name, f"~/.local/bin -> {target}", status)
    listings = {
        "brew": (["brew", "list", "--formula", "--versions"], lambda l: l.split()[0]),
        "uv": (["uv", "tool", "list"], lambda l: None if l.startswith("-") else l.split()[0]),
        "pipx": (["pipx", "list", "--short"], lambda l: l.split()[0]),
        "flatpak": (["flatpak", "list", "--app", "--columns=application,version,installation"], lambda l: l.split()[0]),
    }
    for channel, (cmd, key) in listings.items():
        if not sys_.which(cmd[0]):
            continue
        for line in sys_.run(*cmd).stdout.splitlines():
            if line.strip() and (name := key(line.strip())):
                add(f"{channel}", name, line.strip(), _status(name, declared_tools, tolerated))

    declared_boxes = {b["name"] for b in boxes.declared(ctx)}
    if sys_.which("distrobox"):
        for line in sys_.run("distrobox", "list", "--no-color").stdout.splitlines()[1:]:
            cols = [c.strip() for c in line.split("|")]
            if len(cols) >= 4:
                add("box", cols[1], cols[3], _status(cols[1], declared_boxes, set()))
    return items


def main(ctx, as_json=False):
    items = gather(ctx)
    if as_json:
        print(json.dumps({"profile": ctx.policy["profile"], "mode": ctx.policy["mode"], "items": items}, indent=1))
        return 0
    print(f"profile {ctx.policy['profile']}, mode {ctx.policy['mode']}")
    for cat in sorted({i["category"] for i in items}):
        print(f"\n{cat}")
        for i in sorted((i for i in items if i["category"] == cat), key=lambda i: (i["status"], i["name"])):
            print(f"  {i['status']:10} {i['name']:40} {i['detail']}")
    counts = {s: sum(1 for i in items if i["status"] == s) for s in ("managed", "platform", "tolerated", "unmanaged")}
    print("\n" + ", ".join(f"{v} {k}" for k, v in counts.items()))
    return 0
