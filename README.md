# homelab-gatekeeper

A DevSecOps gatekeeper for machines you run yourself: a home server, a VPS, a Linux desktop or an immutable
desktop. Every change to what is installed or running goes through one flow, is **declared in a git repository**,
and is checked afterwards. It works for people at a terminal and for AI coding agents (Claude Code, opencode, or
any agent that reads Agent Skills or `AGENTS.md`).

> **Status: pre-release.** The policy and the agent skill are ready to read and use. The `gatekeeper` CLI lands in
> the next milestones (see [Roadmap](#roadmap)).

## Why

Machines drift. Tools get installed with whatever command was handy (`curl | sh`, `sudo npm -g`, a stray
`docker run`), services listen on every interface "for a minute", and nobody remembers how the box was built. AI
agents make this faster: they install things confidently and leave no record.

homelab-gatekeeper answers one question before every change: **how should this enter the machine, so that it can be
rebuilt identically, audited, updated on purpose and removed cleanly, with the least privilege?**

## Principles

1. **Git is the source of truth.** What runs, how, with which limits and which version, lives in an *instance*
   repository. The machine is a projection of it.
2. **Everything that runs is a systemd user unit**: an executable in a `.service`, or an OCI image in a rootless
   Podman Quadlet `.container`. Every service has a memory limit and listens on loopback only.
3. **Pinned and verified**: exact versions, checksums, image digests. An update is a commit; a rollback is `git revert`.
4. **Least privilege**: user scope before system scope, rootless before rootful.
5. **Secrets never enter git**, logs, command lines or an agent's context.
6. **Warn, don't block**: agents get a warning when a command changes the machine outside the flow; the check catches
   whatever slipped through.

## Choosing how to install something

| Kind | Preference order |
|---|---|
| Service (runs unattended, listens on a port) | systemd unit (binary or venv) · rootless Quadlet container |
| OS integration (drivers, VPN, SSH, firewall, container engine) | the distribution's package manager · image layer (immutable) |
| Command-line tool | official ecosystem channel, pinned (npm + lockfile, uv/pipx, release + sha256) · Homebrew · declared Distrobox |
| Graphical app (desktops) | Flatpak (user) · AppImage + sha256 |
| Development environment | declared Distrobox |

Docker Compose, `docker run`, `brew services`, `curl | sh` and global installs with `sudo` are not used; the
[formats reference](skills/homelab-gatekeeper/references/formats.md) explains each choice.

## Profiles

| Profile | Mode |
|---|---|
| `server` | `strict`: anything running that is not declared is a violation |
| `desktop` | `inventory`: declared things are enforced, the rest is listed for the owner |
| `immutable-desktop` | `inventory`, with Flatpak, Homebrew and Distrobox as the native paths |

## What is here

```
policy/default.toml                     profiles, channels, rules, guard patterns (data the CLI reads)
skills/homelab-gatekeeper/SKILL.md      the agent skill (Agent Skills format)
skills/homelab-gatekeeper/references/   formats, security, maintenance, instance layout, profiles
scripts/privacy-check                   refuses to publish anything that identifies a person or a machine
tests/
```

## Using the skill today

- **Claude Code**: copy or link `skills/homelab-gatekeeper` into `~/.claude/skills/` (a plugin with hooks comes later).
- **opencode**: link it into `~/.config/opencode/skills/` (opencode also reads `~/.claude/skills`).
- **Other agents**: point your `AGENTS.md` at `skills/homelab-gatekeeper/SKILL.md`.

## Roadmap

1. Policy and agent skill. *(this release)*
2. The `gatekeeper` CLI (Python, standard library only): `deploy`, `bump`, `remove`, `status`, `check`,
   `inventory`, `tools apply`, `box apply`, `guard`.
3. Maintenance and security: `audit` (with optional Trivy, Gitleaks, OSV-Scanner), `updates`, `clean --plan`,
   `backup` (restic).
4. Agent adapters: a Claude Code plugin (skill, subagent, warning hook), an opencode plugin, an `AGENTS.md` snippet.

## Contributing

Run `python3 -m unittest discover -s tests` and `scripts/privacy-check` before every push. Keep examples generic
(`example-host`, `example.com`).

## License

[MIT](LICENSE)
