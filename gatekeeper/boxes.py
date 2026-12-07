"""Distrobox environments declared in <host>/boxes/*.ini, in Distrobox's own `assemble` format.

Each section of an .ini file is one box (`image=`, `additional_packages=`, `exported_bins=`, `replace=`...).
"""
import configparser

from .context import Fail


def declared(ctx):
    boxes = []
    for f in sorted((ctx.host_dir / "boxes").glob("*.ini")):
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        cp.read(f)
        for name in cp.sections():
            boxes.append({"name": name, "file": f, "image": cp[name].get("image", "")})
    return boxes


def findings(box):
    img = box["image"]
    if not img:
        return [f"{box['name']}: no image="]
    if "@sha256:" not in img and (":" not in img.rsplit("/", 1)[-1] or img.endswith(":latest")):
        return [f"{box['name']}: image {img} floats; pin a version tag or a digest"]
    return []


def apply(ctx, dry=False):
    if "distrobox" not in ctx.policy["channels"]["dev-env"]:
        raise Fail(f"Distrobox is not a dev-env channel for profile {ctx.policy['profile']}")
    boxes = declared(ctx)
    if not boxes:
        print("no boxes in boxes/")
        return
    if not ctx.system.which("distrobox"):
        raise Fail("distrobox is not installed")
    for b in boxes:
        for f in findings(b):
            print(f"warning: {f}")
    for f in sorted({b["file"] for b in boxes}):
        cmd = ["distrobox", "assemble", "create", "--file", str(f)] + (["--dry-run"] if dry else [])
        r = ctx.system.run(*cmd)
        print(r.stdout.strip() or f"applied {f.name}")
        if r.returncode:
            raise Fail(f"distrobox assemble failed for {f.name}:\n{r.stderr.strip()}")
