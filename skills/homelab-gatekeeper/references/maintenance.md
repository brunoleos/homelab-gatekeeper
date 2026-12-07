# Maintenance: updates, health and drift, cleanup, backup and restore

## Cadence

| Task | Server | Desktop | How |
|---|---|---|---|
| Drift and rules | daily, on a timer | weekly or on demand | `gatekeeper check` |
| Security posture | weekly | monthly | `gatekeeper audit` |
| Security updates | as soon as available (automatic security-only is reasonable) | the distribution's default | system channel |
| Tool and image updates | monthly, or when a scanner flags one | when wanted | `gatekeeper updates`, then a commit per bump |
| Backups | daily, on a timer | daily or weekly | `gatekeeper backup run` |
| Restore test | monthly | quarterly | `gatekeeper backup restore-test` |
| Cleanup | monthly | when disk is tight | `gatekeeper clean --plan` |

## Updates

1. `gatekeeper updates` lists what is behind, security fixes first: system packages, declared tools by channel,
   images whose tag moved past the pinned digest, Distrobox images.
2. For each update: read the changelog for breaking changes; bump the version or digest in the instance
   (`gatekeeper bump <app> <version>` for apps; the tool list or box file otherwise); review the diff; commit.
3. Apply, then `gatekeeper check`. A failed update is rolled back with `git revert` and an apply, not by hand.
4. Kernel or libc updates leave a reboot pending: schedule it, and confirm the VPN and SSH come back after it.

Self-updating tools the owner chose to tolerate (desktop) are listed by `inventory` with their current version,
not bumped by the gatekeeper.

## Health and drift

`gatekeeper check` compares the machine with the instance:
- units and containers running but not declared, or declared but not running;
- installed versions different from the declared ones;
- rule violations (listeners beyond loopback, missing `MemoryMax`, unpinned images, secrets files with loose modes);
- failed units, failed transient units left behind, a pending reboot, disk above 85%.

In `strict` mode an undeclared item is a violation; in `inventory` mode it is listed so the owner can declare,
tolerate or remove it. Each finding is one of: a forgotten declaration, an experiment to clean up, or something
nobody put there (treat as a security event: `references/security.md`, incident response).

## Cleanup

`gatekeeper clean --plan` lists, with sizes, what can go: old artifact versions not referenced by any rollback
window, dangling and unused images, build caches, package caches, stale venvs, leftovers of transient units,
old journal beyond the cap. It never deletes on its own: the owner approves the list, and data directories of
removed apps are only deleted on an explicit, separate request.

## Backup and restore (restic)

Declared per host in `backup.toml`:

```toml
repository = "sftp:backup@example-host:/srv/restic/this-host"   # or rest:, s3:, b2:, local path
password-file = "~/.config/gatekeeper/secrets/restic-password"   # mode 600, copy in the password manager
paths = ["~/rag", "~/.local/share/myapp"]
exclude = ["**/cache", "**/*.tmp"]
schedule = "daily"
keep = { daily = 7, weekly = 4, monthly = 6 }
```

- `gatekeeper backup run`: `restic backup` of the declared paths, then `restic forget --prune` with the retention
  (prune from another machine when the repository is append-only).
- `gatekeeper backup check`: age of the last snapshot against the schedule, and `restic check` with
  `--read-data-subset` so the data, not just the index, is verified over time.
- `gatekeeper backup restore-test`: restore a sample of files to a temporary directory and compare hashes with
  the live copies; report the time a full restore would take.
- What to back up: data that git cannot rebuild (databases, user files, application state). Not: images, venvs,
  caches, anything the instance repository recreates.
- Applications with a live database are backed up through their own consistent dump (SQLite `.backup`,
  `pg_dump`) into a path that restic then copies.
