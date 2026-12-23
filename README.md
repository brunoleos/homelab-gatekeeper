# homelab-gatekeeper

A DevSecOps gatekeeper for machines you run yourself: a home server, a VPS, a Linux desktop or an immutable
desktop. Every change to what is installed or running goes through one flow, is **declared in a git repository**,
and is checked afterwards. It works for people at a terminal and for AI coding agents (Claude Code, opencode, or
any agent that reads Agent Skills or `AGENTS.md`).

> **Status: 0.3.2, early.** Policy, agent skill, CLI, maintenance and security commands, and adapters for Claude Code
> and opencode all work and are tested; expect the instance format to evolve.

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

## Install

Python 3.11+ and no dependencies. Use a release tag:

```bash
git clone --branch vX.Y.Z https://github.com/brunoleos/homelab-gatekeeper ~/.local/share/homelab-gatekeeper
~/.local/share/homelab-gatekeeper/install.sh          # links ~/.local/bin/gatekeeper
echo 'host_dir = "/path/to/instance/hosts/this-host"' > ~/.config/gatekeeper/config.toml
gatekeeper check
```

The instance layout is described in
[instance-layout.md](skills/homelab-gatekeeper/references/instance-layout.md).

## Commands

| Command | What it does |
|---|---|
| `gatekeeper deploy <app>` | Install or update an app as declared; refuses what breaks a rule and leaves everything as it was |
| `gatekeeper bump <app> <version>` | Download the new version, show the diff of its `deploy/` units, update `app.toml` |
| `gatekeeper remove <app>` | Stop the app and delete the units it installed (artifacts and data stay) |
| `gatekeeper status` | Declared and installed version of each app, and its units |
| `gatekeeper check` | Rules and drift against the instance, in the profile's mode; exit 1 on a violation |
| `gatekeeper inventory [--json]` | Everything on the machine (units, containers, listeners, tools, Flatpaks, Distroboxes), managed or not |
| `gatekeeper tools apply` / `tools lock` | Install the declared command-line tools / write the npm lockfile to commit |
| `gatekeeper box apply` | Create or update the declared Distroboxes (`distrobox assemble`) |
| `gatekeeper guard -- <command>` | Warn if a shell command changes the machine outside this flow (for agent hooks) |
| `gatekeeper audit [--scan]` | Security posture, read-only: exposure, access, secrets, patching, hardening; each finding with evidence and fix. `--scan` adds Gitleaks, Trivy and OSV-Scanner when installed |
| `gatekeeper updates` | What is behind, security first, and how each update enters |
| `gatekeeper clean --plan` | What can be deleted, with sizes and commands; it never deletes anything itself |
| `gatekeeper backup init\|run\|check\|restore-test` | restic backups declared in `backup.toml`, with stale-backup alerts and restore tests that compare hashes |

## What is here

```
bin/gatekeeper, gatekeeper/             the CLI (Python standard library only)
.claude-plugin/, hooks/, agents/       the Claude Code plugin and marketplace
adapters/                              opencode plugin, AGENTS.md snippet
policy/default.toml                     profiles, channels, rules, guard patterns (data the CLI reads)
skills/homelab-gatekeeper/SKILL.md      the agent skill (Agent Skills format)
skills/homelab-gatekeeper/references/   formats, security, maintenance, instance layout, profiles
scripts/privacy-check                   refuses to publish anything that identifies a person or a machine
tests/
```

## Agents

The rules live in the CLI (`gatekeeper guard`, `gatekeeper check`...) and the skill; each agent gets a thin adapter.

- **Claude Code**: the plugin bundles the skill, a `gatekeeper` subagent and a `PreToolUse` hook that warns (never
  blocks) when a Bash command changes the machine outside the flow.
  ```
  /plugin marketplace add brunoleos/homelab-gatekeeper
  /plugin install homelab-gatekeeper@homelab-gatekeeper
  ```
  The hook reads the policy of the host it finds (see Install); the `gatekeeper` command itself must be installed
  for the skill's workflow.
- **opencode**: `install.sh --opencode` links the skill and a plugin that shows a warning toast and adds a note
  to the command's output for the model.
- **Other agents**: paste [`adapters/AGENTS.md`](adapters/AGENTS.md) into your agent's instructions.
- **claude.ai**: the skill folder can be uploaded as a skill; there it can advise but not run commands.

## Roadmap

1. Policy and agent skill. *(done)*
2. The `gatekeeper` CLI (Python, standard library only): `deploy`, `bump`, `remove`, `status`, `check`,
   `inventory`, `tools`, `box`, `guard`. *(done)*
3. Maintenance and security: `audit` (with optional Trivy, Gitleaks, OSV-Scanner), `updates`, `clean --plan`,
   `backup` (restic). *(done)*
4. Agent adapters: a Claude Code plugin (skill, subagent, warning hook), an opencode plugin, an `AGENTS.md` snippet.
   *(done, 0.1.0)*
5. Apps built on the host: a `[build]` table and `apps/<app>/build/` (a Containerfile with bases pinned by
   digest), rebuilt only when the context changes. *(done, 0.2.0)*
6. Code from git in a build: `[build.source]` clones a tag, checks the commit and adds the tree to the context.
   *(done, 0.3.0)*

## Contributing

Run `python3 -m unittest discover -s tests` from the repository root and `scripts/privacy-check` before every push. Keep examples generic
(`example-host`, `example.com`).

## License

[MIT](LICENSE)
