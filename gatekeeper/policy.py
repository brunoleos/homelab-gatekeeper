"""The default policy merged with a host's host.toml.

The merged policy has: profile, mode, channels (per kind), rules (name -> deny | warn | off), guard,
listeners (allowed beyond loopback), platform (units installed outside apps/), tolerated.
"""
import tomllib
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "policy" / "default.toml"
SEVERITIES = ("deny", "warn", "off")


def load(host_dir, default=DEFAULT):
    base = tomllib.loads(Path(default).read_text())
    host_file = Path(host_dir) / "host.toml"
    host = tomllib.loads(host_file.read_text()) if host_file.exists() else {}
    name = host.get("profile", "server")
    if name not in base["profiles"]:
        raise ValueError(f"host.toml: unknown profile {name!r} (known: {', '.join(base['profiles'])})")
    prof = base["profiles"][name]
    rules = {**base["rules"], **host.get("rules", {})}
    bad = {k: v for k, v in rules.items() if v not in SEVERITIES}
    if bad:
        raise ValueError(f"host.toml: rule severities must be deny, warn or off: {bad}")
    return {
        "profile": name,
        "mode": host.get("mode", prof["mode"]),
        "channels": {k: prof.get(k, []) for k in base["kinds"]},
        "rules": rules,
        "guard": base.get("guard", []) + host.get("guard", []),
        "listeners": host.get("listeners", {}).get("allow", []),
        "platform": {"units": host.get("platform", {}).get("units", []),
                     "unlimited-memory": host.get("platform", {}).get("unlimited-memory", [])},
        "tolerated": {"units": host.get("tolerated", {}).get("units", []),
                      "tools": host.get("tolerated", {}).get("tools", [])},
    }


def severity(pol, rule):
    return pol["rules"].get(rule, "off")
