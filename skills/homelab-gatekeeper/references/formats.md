# Channels: when to use each, and why

The question is never "what is easiest to type now" but "what can be rebuilt identically, audited, updated
on purpose and removed cleanly, with the least privilege". Two principles decide most cases:

1. **The author's official channel**: install the tool the way its authors build, test and document it.
2. **The narrowest scope with a pinned version**: user scope before system scope, exact versions recorded in git.

## Decision order

```
Does it run unattended or listen on a port?            → service
Does it integrate with the OS itself?                  → system
Is it a graphical app (desktop profiles only)?         → gui
Is it a whole development environment?                 → dev-env
Otherwise                                              → cli
```

## service

| Channel | Use when | Notes |
|---|---|---|
| `systemd-unit` | You have an executable: a static binary (Go, Rust), or your own Python app in a venv | Simplest and lightest. The unit ships with the app (`deploy/<app>.service`); the instance adds a drop-in with `MemoryMax`, port and secrets file |
| `quadlet` | Third-party apps, anything multi-tenant or needing isolation, or system libraries you do not want on the host | Rootless Podman; image pinned by digest; `PublishPort=127.0.0.1:...`; a `.network` per tenant; a `.slice` for aggregate limits |
| `quadlet` + `[build]` | No trustworthy image exists for your architecture, the upstream image is stale, or you need it compiled for this CPU | The Containerfile lives in `apps/<app>/build/`, its base images pinned by digest and its sources pinned by tag **and** commit (or by sha256), your own app's code fetched by `[build.source]`; `deploy` builds `localhost/<name>:<tag>` under a `MemoryMax` and rebuilds only when the context changes. You now own the image's updates |

Rejected for services, and why:
- **Docker / Docker Compose**: a second supervisor beside systemd (its own restart, logs, limits and inventory),
  a root daemon, and it rewrites the firewall so a port written as `"8080:80"` is public. Convert Compose files
  to Quadlet units (one `.container` per service, a shared `.network`); `podlet` can draft the conversion.
- **`brew services`, `pm2`, `nohup`, `screen`, cron for daemons**: invisible to systemd, no limits, no declared state.
- **Snap services**: refresh themselves by default (an update is no longer a commit) and run as root.

## system

The distribution's package manager (`apt`, `dnf`), system-wide, only for what integrates with the OS: drivers,
kernel modules, the VPN client, the SSH server, the firewall, the container engine itself. On immutable systems
prefer what the image already ships; `rpm-ostree install` (image layering) is a last resort because every layered
package slows and can break image updates. Declare it as a platform utility with an idempotent `install.sh`.

## cli

1. **ecosystem** (preferred): the language's official channel, pinned.
   - Node CLIs: `npm` into a user prefix with a committed `package-lock.json` (exact versions of the whole tree).
   - Python CLIs: `uv tool install tool==X.Y.Z` (or `pipx`). Never the system Python, never `--break-system-packages`.
   - Go/Rust CLIs: the release binary for the machine's architecture, checked by sha256 (and signature when published).
     Avoid `cargo install` / `go install` on small hosts: they compile on the machine and pin poorly.
2. **brew**: when the tool is missing or too old in the distribution and has no clean ecosystem channel, or when the
   owner wants one manager across Linux and macOS. Homebrew supports Linux ARM64 since 5.0. Trade-offs: pinning is
   weak (a Brewfile records names; `brew pin` freezes upgrades), it brings its own copies of libraries, and the
   default prefix (`/home/linuxbrew/.linuxbrew`) needs sudo once to create; another prefix loses bottles and compiles.
3. **distrobox**: when the tool needs another distribution's userland (a package only Arch or Fedora has, another
   glibc) or drags in build dependencies you do not want on the host.

Never: `sudo npm -g`, `sudo pip`, `curl | sh` installers (download, verify, read, then run), copying binaries into
`/usr/local/bin` by hand.

## gui (desktops only)

1. **flatpak**, user installation (`--user`), from a declared remote. Sandboxed, updated together, removable.
2. **appimage**, checked by sha256, under `~/Applications`, when there is no Flatpak. It needs FUSE and integrates
   poorly; pin the exact file.
3. **distro-package** on mutable desktops, for apps that need deep system integration.

**Why not Flatpak or AppImage on a server?** Both are desktop formats: Flatpak expects a graphical session, D-Bus and
portals (and uses bubblewrap, which some hardened kernels restrict); AppImage is a double-click executable mounted
through FUSE. Neither supervises a service. On a server they add weight without adding anything.

## dev-env

A **declared Distrobox** (`distrobox assemble` file in the instance): pinned image, packages, exported commands.
It is recreatable and keeps compilers and `-dev` packages off the host. It shares `$HOME` and the user's
privileges: it is **not** a security boundary, never run services or untrusted code in it as if it were.

## Updating and removing

Every channel above has a declared update path (change the version in git, apply) and a clean removal (the
gatekeeper removes what it installed; data directories stay until the owner deletes them on purpose).
A tool that updates itself is fine on a desktop when the owner wants it: declare it as **tolerated** instead of
pinning it, so the inventory shows it without flagging drift.
