"""systemd and Quadlet unit files: parsing and the names systemd gives them."""
from pathlib import Path

SYSTEMD = {".service", ".timer", ".socket", ".path"}
# Quadlet file suffix -> suffix of the service it generates (before ".service").
QUADLET = {".container": "", ".network": "-network", ".volume": "-volume", ".pod": "-pod",
           ".image": "-image", ".build": "-build", ".kube": ""}


def is_unit(path):
    return Path(path).suffix in SYSTEMD or Path(path).suffix in QUADLET


def parse(text):
    """(section, key, value) for every assignment; repeated keys are all kept."""
    section, out = None, []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif "=" in line:
            k, v = line.split("=", 1)
            out.append((section, k.strip(), v.strip()))
    return out


def service_of(name):
    """The unit systemd runs for a file: itself for systemd units, the generated service for Quadlet files."""
    p = Path(name)
    if p.suffix in QUADLET:
        return p.stem + QUADLET[p.suffix] + ".service"
    return p.name


def stop_and_disable(system, unit):
    """Quadlet-generated units refuse `disable`, which is fine: stopping is what matters."""
    system.ctl("stop", unit)
    system.ctl("disable", unit)
