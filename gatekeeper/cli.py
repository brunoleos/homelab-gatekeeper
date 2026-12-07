"""gatekeeper: declare, apply and check what runs on a self-managed machine.

  gatekeeper deploy <app> [--force]   install or update an app as declared in apps/<app>/
  gatekeeper bump <app> <version>     set a new version in app.toml and show what changes in deploy/
  gatekeeper remove <app>             stop the app and delete what the gatekeeper installed for it
  gatekeeper status                   declared and installed version of each app, and its units
  gatekeeper check [--quiet]          rules and drift; exit 1 on a violation
  gatekeeper inventory [--json]       everything on the machine, managed or not
  gatekeeper tools apply [--dry-run]  install the command-line tools declared in tools.toml
  gatekeeper tools lock               write the npm manifest and lockfile for tools.toml (then commit)
  gatekeeper box apply [--dry-run]    create or update the Distroboxes declared in boxes/
  gatekeeper guard [--json] -- <cmd>  warn if a shell command changes the machine outside this flow
  gatekeeper audit [--json] [--scan]  security posture, read-only; --scan also runs Gitleaks, Trivy, OSV-Scanner
  gatekeeper updates [--json]         what is behind, security first
  gatekeeper clean --plan [--json]    what can be deleted, with sizes; never deletes anything itself
  gatekeeper backup init|run|check|restore-test   restic backups declared in backup.toml

The host directory comes from --host-dir, $GATEKEEPER_HOST_DIR, ~/.config/gatekeeper/config.toml
(host_dir = "..."), or hosts/<hostname>/ in the repository around the current directory.
"""
import argparse
import sys

from . import __version__, apps, audit, backup, boxes, clean, guard, inventory, policy, tools, updates
from . import check as check_mod
from .context import Context, Fail, find_host_dir


def parser():
    p = argparse.ArgumentParser(prog="gatekeeper", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    p.add_argument("--host-dir", help="the instance's directory for this host (with host.toml)")
    p.add_argument("--version", action="version", version=f"gatekeeper {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("deploy")
    d.add_argument("app")
    d.add_argument("--force", action="store_true", help="deploy even with uncommitted changes (testing only)")
    b = sub.add_parser("bump")
    b.add_argument("app")
    b.add_argument("version")
    sub.add_parser("remove").add_argument("app")
    sub.add_parser("status")
    sub.add_parser("check").add_argument("--quiet", action="store_true")
    sub.add_parser("inventory").add_argument("--json", action="store_true")
    t = sub.add_parser("tools")
    t.add_argument("action", choices=["apply", "lock"])
    t.add_argument("--dry-run", action="store_true")
    bx = sub.add_parser("box")
    bx.add_argument("action", choices=["apply"])
    bx.add_argument("--dry-run", action="store_true")
    a = sub.add_parser("audit")
    a.add_argument("--json", action="store_true")
    a.add_argument("--scan", action="store_true", help="also run the external scanners that are installed")
    sub.add_parser("updates").add_argument("--json", action="store_true")
    c = sub.add_parser("clean")
    c.add_argument("--plan", action="store_true", required=True, help="list what can be deleted (the only mode)")
    c.add_argument("--json", action="store_true")
    bk = sub.add_parser("backup")
    bk.add_argument("action", choices=["init", "run", "check", "restore-test"])
    g = sub.add_parser("guard")
    g.add_argument("--json", action="store_true")
    g.add_argument("command", nargs=argparse.REMAINDER)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.cmd == "guard":
            # The guard must work anywhere, even outside an instance: fall back to the default policy.
            try:
                pol = policy.load(find_host_dir(args.host_dir))
            except Fail:
                pol = policy.load("/nonexistent")
            cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
            return guard.main(pol, " ".join(cmd), args.json)
        ctx = Context(find_host_dir(args.host_dir))
        if args.cmd == "deploy":
            apps.deploy(ctx, args.app, args.force)
        elif args.cmd == "bump":
            apps.bump(ctx, args.app, args.version)
        elif args.cmd == "remove":
            apps.remove(ctx, args.app)
        elif args.cmd == "status":
            apps.status(ctx)
        elif args.cmd == "check":
            return check_mod.check(ctx, args.quiet)
        elif args.cmd == "inventory":
            return inventory.main(ctx, args.json)
        elif args.cmd == "tools":
            tools.lock(ctx) if args.action == "lock" else tools.apply(ctx, args.dry_run)
        elif args.cmd == "box":
            boxes.apply(ctx, args.dry_run)
        elif args.cmd == "audit":
            return audit.main(ctx, args.json, args.scan)
        elif args.cmd == "updates":
            return updates.main(ctx, args.json)
        elif args.cmd == "clean":
            return clean.main(ctx, args.json)
        elif args.cmd == "backup":
            if args.action == "init":
                backup.init(ctx)
            elif args.action == "run":
                backup.run(ctx)
            else:
                return backup.check(ctx) if args.action == "check" else backup.restore_test(ctx)
        return 0
    except (Fail, ValueError) as e:
        print(f"gatekeeper: {e}", file=sys.stderr)
        return 1
