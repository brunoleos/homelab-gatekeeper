"""audit: read-only security posture, one finding per issue, with evidence and a fix.

Severity: critical (exploitable now), high (one more mistake makes it critical), medium (missing defence in
depth), low and info (hygiene). Checks that need root use `sudo -n`; when that is not possible the audit says
what it could not see instead of passing silently. External scanners (Gitleaks, Trivy, OSV-Scanner) run only
with --scan, because they download databases and take time.
"""
import json
import re
from pathlib import Path

from . import check, units

ORDER = ("critical", "high", "medium", "low", "info")
REBOOT_FLAG = Path("/var/run/reboot-required")    # Debian and Ubuntu
JOURNAL_DIR = Path("/var/log/journal")             # exists when the journal is persistent
SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)", re.I)
SECRET_VALUE = {
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Anthropic key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "Slack token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
}


def _finding(out, severity, area, what, evidence, fix, owner=False):
    out.append({"severity": severity, "area": area, "what": what, "evidence": evidence, "fix": fix, "owner": owner})


# ---------- network ----------

def network(ctx, out):
    for proto, local, port, iface, process in check.listeners(ctx):
        if not check.listener_allowed(ctx.policy, proto, port, iface, process):
            _finding(out, "high", "network", f"{proto} {local} listens beyond loopback and is not declared",
                     "ss -H -ltnup", "Bind it to 127.0.0.1 and expose it through the VPN or a proxy; or declare it in "
                     "host.toml [listeners] if it must stay.")
    if ctx.system.which("tailscale"):
        r = ctx.system.run("tailscale", "funnel", "status")
        if r.returncode == 0 and re.search(r"https?://\S+", r.stdout) and "Funnel on" in r.stdout:
            _finding(out, "high", "network", "Tailscale Funnel exposes a service to the public internet",
                     "tailscale funnel status", "Treat it as a public deployment (authentication, rate limits, patching) "
                     "or turn Funnel off.", owner=True)


# ---------- access ----------

def access(ctx, out):
    sys_ = ctx.system
    r = sys_.run("sudo", "-n", "sshd", "-T")
    if r.returncode != 0:
        if sys_.which("sshd") or r.stderr:
            _finding(out, "info", "access", "SSH configuration not audited (needs passwordless sudo)", "sudo -n sshd -T",
                     "Run `sudo sshd -T` and review PermitRootLogin, PasswordAuthentication, KbdInteractiveAuthentication.")
    else:
        cfg = dict(l.split(None, 1) for l in r.stdout.splitlines() if " " in l)
        if cfg.get("permitrootlogin") == "yes":
            _finding(out, "high", "access", "SSH allows root login with a password", "sshd -T: permitrootlogin yes",
                     "PermitRootLogin no (or prohibit-password), with a tested recovery path first.", owner=True)
        if cfg.get("passwordauthentication") == "yes":
            _finding(out, "high", "access", "SSH accepts passwords", "sshd -T: passwordauthentication yes",
                     "PasswordAuthentication no, after confirming key login works from every device you use.", owner=True)
        if cfg.get("kbdinteractiveauthentication") == "yes":
            _finding(out, "medium", "access", "SSH keyboard-interactive authentication is on",
                     "sshd -T: kbdinteractiveauthentication yes", "KbdInteractiveAuthentication no, unless you use 2FA through PAM.",
                     owner=True)
        if cfg.get("x11forwarding") == "yes":
            _finding(out, "low", "access", "SSH X11 forwarding is on", "sshd -T: x11forwarding yes", "X11Forwarding no.",
                     owner=True)
    keys = ctx.home / ".ssh" / "authorized_keys"
    if keys.exists():
        lines = [l for l in keys.read_text().splitlines() if l.strip() and not l.startswith("#")]
        _finding(out, "info", "access", f"{len(lines)} authorized SSH key(s) for this user", f"ssh-keygen -lf {keys}",
                 "Every key should be known; record each fingerprint and its purpose in the instance.")
    groups = sys_.run("id", "-Gn").stdout.split()
    for g in sorted(set(groups) & {"docker", "lxd", "libvirt"}):
        _finding(out, "high", "access", f"the user is in the {g} group, which is root-equivalent", "id -Gn",
                 f"Prefer rootless tools; remove the user from {g} if nothing needs it.", owner=True)
    sudo_l = sys_.run("sudo", "-n", "-l")
    if sudo_l.returncode == 0 and re.search(r"NOPASSWD:\s*ALL", sudo_l.stdout):
        _finding(out, "medium", "access", "passwordless sudo for this user: every agent session running as it is "
                 "effectively root", "sudo -n -l: (ALL) NOPASSWD: ALL",
                 "Decide deliberately: a separate admin account, sudo with a password for agents, or accept it.", owner=True)


# ---------- secrets ----------

def secrets(ctx, out, scan=False):
    sys_ = ctx.system
    sdir = ctx.secrets
    if sdir.exists():
        if sdir.stat().st_mode & 0o077:
            _finding(out, "high", "secrets", f"{sdir} is readable by other users", f"stat {sdir}", f"chmod 700 {sdir}")
        for f in sorted(sdir.iterdir()):
            if f.is_file() and f.stat().st_mode & 0o077:
                _finding(out, "high", "secrets", f"{f.name} is readable by other users", f"stat {f}", f"chmod 600 {f}")
    top = sys_.run("git", "-C", str(ctx.host_dir), "rev-parse", "--show-toplevel").stdout.strip()
    if top:
        tracked = sys_.run("git", "-C", top, "ls-files").stdout.splitlines()
        for rel in tracked:
            name = rel.rsplit("/", 1)[-1]
            if name == ".env" or (name.startswith(".env.") and name != ".env.example") or name.endswith((".pem", ".key")):
                _finding(out, "critical", "secrets", f"{rel} is tracked by git", "git ls-files",
                         "Remove it from git, rotate every secret it held, and add it to .gitignore.")
                continue
            try:
                text = (Path(top) / rel).read_text(errors="strict")
            except (UnicodeDecodeError, OSError):
                continue
            for kind, rx in SECRET_VALUE.items():
                if rx.search(text):
                    _finding(out, "critical", "secrets", f"{rel} contains what looks like a {kind}", "pattern match "
                             "(value not shown)", "Rotate the secret, then remove it from the file and from history.")
        if scan and sys_.which("gitleaks"):
            r = sys_.run("gitleaks", "git", "--no-banner", "--redact", "--exit-code", "1", top)
            if r.returncode == 1:
                _finding(out, "critical", "secrets", "Gitleaks found secrets in the instance history",
                         "gitleaks git --redact", "Rotate each secret; rewriting history alone does not un-leak it.")
    for unit_dir in ctx.unit_dirs.values():
        for f in sorted(unit_dir.glob("*")) if unit_dir.exists() else []:
            if f.is_file() and units.is_unit(f):
                for s, k, v in units.parse(f.read_text()):
                    if k == "Environment" and SECRET_NAME.search(v.split("=", 1)[0]):
                        _finding(out, "medium", "secrets", f"{f.name} puts a secret-looking variable in Environment=",
                                 f"{f.name}: Environment={v.split('=', 1)[0]}=...",
                                 "Use EnvironmentFile= (mode 600) or a Podman secret: Environment= is visible to "
                                 "`systemctl show`.")
    for p in (".oci", ".aws/credentials", ".config/gcloud/credentials.db", ".azure"):
        if (ctx.home / p).exists():
            _finding(out, "medium", "secrets", f"cloud credentials on the host (~/{p})", f"ls ~/{p}",
                     "Keep cloud admin credentials off the host; use scoped, short-lived tokens when needed.", owner=True)


# ---------- patching ----------

def patching(ctx, out):
    sys_ = ctx.system
    if sys_.which("apt"):
        lines = [l for l in sys_.run("apt", "list", "--upgradable").stdout.splitlines() if "/" in l]
        security = [l for l in lines if "-security" in l]
        if security:
            _finding(out, "high", "patching", f"{len(security)} security update(s) pending ({len(lines)} updates in all)",
                     "apt list --upgradable", "sudo apt update && sudo apt full-upgrade", owner=True)
        elif lines:
            _finding(out, "low", "patching", f"{len(lines)} non-security update(s) pending", "apt list --upgradable",
                     "Apply on the usual cadence.", owner=True)
        if sys_.run("systemctl", "is-enabled", "unattended-upgrades").stdout.strip() not in ("enabled",) \
                and ctx.policy["profile"] == "server":
            _finding(out, "low", "patching", "automatic security updates are not enabled",
                     "systemctl is-enabled unattended-upgrades", "Enable unattended-upgrades for security updates only.",
                     owner=True)
    elif sys_.which("dnf") and not sys_.which("rpm-ostree"):
        sec = [l for l in sys_.run("dnf", "updateinfo", "list", "--security", "-q").stdout.splitlines() if l.strip()]
        if sec:
            _finding(out, "high", "patching", f"{len(sec)} security advisory update(s) pending",
                     "dnf updateinfo list --security", "sudo dnf upgrade --security", owner=True)
    if REBOOT_FLAG.exists():
        _finding(out, "medium", "patching", "a reboot is pending (kernel or core library update)", str(REBOOT_FLAG),
                 "Schedule a reboot and confirm the VPN and SSH come back.", owner=True)


# ---------- hardening ----------

def hardening(ctx, out):
    sys_ = ctx.system
    managed, _ = check.managed_units(ctx)
    for unit in sorted(u for u in managed if u.endswith(".service")):
        r = sys_.run("systemd-analyze", "--user", "security", "--no-pager", unit)
        m = re.search(r"Overall exposure level for \S+:\s*([\d.]+)\s+(\w+)", r.stdout)
        if m and float(m.group(1)) >= 7.0:
            _finding(out, "medium", "hardening", f"{unit} runs with weak sandboxing ({m.group(1)} {m.group(2)})",
                     f"systemd-analyze --user security {unit}", "Add the hardening baseline from "
                     "references/security.md section 7 to its drop-in, then re-check the score.")
    qdir = ctx.unit_dirs["quadlet"]
    for f in sorted(qdir.glob("*.container")) if qdir.exists() else []:
        keys = {k for _, k, _ in units.parse(f.read_text())}
        missing = [k for k in ("NoNewPrivileges", "DropCapability") if k not in keys]
        if missing:
            _finding(out, "low", "hardening", f"{f.name} lacks {', '.join(missing)}", f"{f}",
                     "NoNewPrivileges=true and DropCapability=ALL (add back only what the image needs).")
    if not JOURNAL_DIR.exists():
        _finding(out, "low", "hardening", "the system journal is not persistent", "ls /var/log/journal",
                 "Storage=persistent in journald.conf, with a size cap, so logs survive a reboot.", owner=True)


# ---------- external scanners ----------

def scanners(ctx, out, scan):
    sys_ = ctx.system
    missing = [s for s in ("gitleaks", "trivy", "osv-scanner") if not sys_.which(s)]
    if missing:
        _finding(out, "info", "scanners", f"not installed: {', '.join(missing)}", "which",
                 "Declare them in tools.toml (release channel, pinned by sha256) for deeper audits with --scan.")
    if not scan:
        return
    if sys_.which("trivy") and sys_.which("podman"):
        for c in json.loads(sys_.run("podman", "ps", "--format", "json").stdout or "[]"):
            image = c.get("Image", "")
            r = sys_.run("trivy", "image", "--quiet", "--severity", "HIGH,CRITICAL", "--format", "json", image)
            try:
                vulns = [v for res in json.loads(r.stdout or "{}").get("Results", []) for v in res.get("Vulnerabilities") or []]
            except json.JSONDecodeError:
                continue
            crit = sum(1 for v in vulns if v.get("Severity") == "CRITICAL")
            if vulns:
                _finding(out, "critical" if crit else "high", "vulnerabilities",
                         f"{image}: {len(vulns)} HIGH/CRITICAL vulnerabilities ({crit} critical)",
                         f"trivy image {image}", "Bump to an image with fixes (gatekeeper bump), then redeploy.")
    if sys_.which("osv-scanner"):
        r = sys_.run("osv-scanner", "scan", "source", "-r", "--format", "json", str(ctx.host_dir))
        try:
            n = sum(len(p.get("vulnerabilities", [])) for res in json.loads(r.stdout or "{}").get("results", [])
                    for p in res.get("packages", []))
        except json.JSONDecodeError:
            n = 0
        if n:
            _finding(out, "high", "vulnerabilities", f"{n} known vulnerabilities in the instance's lockfiles",
                     "osv-scanner scan source -r", "Bump the affected tools and re-lock.")


def run(ctx, scan=False):
    out = []
    network(ctx, out)
    access(ctx, out)
    secrets(ctx, out, scan)
    patching(ctx, out)
    hardening(ctx, out)
    scanners(ctx, out, scan)
    return sorted(out, key=lambda f: ORDER.index(f["severity"]))


def main(ctx, as_json=False, scan=False):
    findings = run(ctx, scan)
    if as_json:
        print(json.dumps(findings, indent=1))
    else:
        for f in findings:
            print(f"{f['severity'].upper():8} [{f['area']}] {f['what']}{'  (needs the owner)' if f['owner'] else ''}")
            print(f"         evidence: {f['evidence']}")
            print(f"         fix:      {f['fix']}")
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ORDER}
        print(", ".join(f"{v} {k}" for k, v in counts.items()))
    return 1 if any(f["severity"] in ("critical", "high") for f in findings) else 0
