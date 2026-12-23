# Instance repository layout

An **instance** is the owner's private (or public) repository that declares their machines. The gatekeeper is
generic; the instance holds the data. One instance can describe several hosts.

```
<instance>/
  README.md                       the owner's notes: inventory, recovery, pending items
  hosts/<host>/
    host.toml                     profile, mode, allowed listeners, tolerated items, policy overrides
    apps/<app>/                   one folder per app (see below)
    tools.toml                    command-line tools, by channel, pinned
    boxes/<name>.ini              Distrobox assemble files
    flatpaks.toml                 Flatpaks (desktop profiles)
    backup.toml                   what to back up, where, how often
    utilities/<name>/install.sh   platform utilities: system-channel changes, idempotent
```

## host.toml

```toml
profile = "server"                  # server | desktop | immutable-desktop
# mode = "strict"                   # defaults to the profile's mode

[listeners]                         # what may listen beyond loopback
allow = ["tcp/22", "udp/41641", "iface:tailscale0"]
# "process:<name>/<proto>" allows any port of one of the user's own processes, for sockets on random ports
# such as the outbound UDP of slirp4netns (rootless Podman): "process:slirp4netns/udp". Never use it for a
# process that accepts connections; name the port instead.

[platform]                          # units installed by utilities/, not by apps/
units = ["vpn-helper.service", "backup.timer"]

[tolerated]                         # present, listed by inventory, never flagged
tools = ["claude", "opencode"]      # e.g. self-updating tools on a desktop
units = []

[rules]                             # policy overrides, with a reason
# systemd-hardening = "deny"
```

## apps/<app>/

```
app.toml                         where the app comes from and which version
<unit>.d/platform.conf           what the host decides: MemoryMax, port, secrets file, hardening
<app>.container / .network       only for third-party apps that do not ship deploy/
build/Containerfile              only for apps built on the host (see [build] below), with what it copies
```

```toml
# app.toml for an app built on the host from apps/<app>/build/
version = "1.9.6"                # informational; the recipe is what is pinned
[build]
image = "localhost/whisper:1.9.6" # the tag the .container uses in Image=; always localhost/
memory = "4G"                    # MemoryMax of the build (default 2G)
[build.args]                     # optional --build-arg values
VERSION = "1.9.6"
```

Every `FROM` in the Containerfile is pinned by digest (a stage name is fine), and what it downloads is pinned by
tag and commit or by sha256 (check it in a `RUN` step with `sha256sum -c`: Buildah before 1.34, as in Podman 4.9,
has no `ADD --checksum`). `deploy` hashes the whole `build/` folder, builds the image with that hash in the
label `gatekeeper.build` only when no image carries it yet, and records it; `check` flags a recipe changed since
the last deploy. `bump` does not apply: edit the recipe and the version, commit, deploy.

```toml
# app.toml for your own app, built on the host from a git repository plus apps/<app>/build/
version = "0.1.0"
[build]
image = "localhost/myapp:0.1.0"
[build.source]
git = "https://github.com/example/myapp.git"   # an SSH URL for a private repository
ref = "v0.1.0"                   # tag (or branch) to clone
commit = "<40-character id>"     # what ref must point to; deploy refuses anything else
dest = "src"                     # where the tree lands in the context (default src; must not exist in build/)
ssh_key = "~/.ssh/id_myapp"      # optional: a read-only deploy key for a private repository
```

`deploy` copies `build/` to a temporary folder, shallow-clones `ref` into `dest`, insists that it is exactly
`commit`, drops `.git` and builds from there; the temporary folder is removed either way. The commit is part of
the build hash, so a release is: tag the app repository, set `ref` and `commit`, commit the instance, deploy. The
Containerfile stays in the instance: the base image digest and the host's choices are the instance's to pin.

```toml
# app.toml for an app that publishes a release tarball with deploy/ inside
version = "1.2.0"
artifact = "https://github.com/example/myapp/releases/download/v{version}/myapp-{version}-aarch64.tar.gz"
sha256 = "..."                   # filled by `gatekeeper bump`
secrets = ["API_KEY"]            # names required in the app's secrets file
```

The **app repository** ships `deploy/<app>.service` or `deploy/<app>.container` (and an optional `deploy/install`
step); it never fixes the host port, memory or secrets. The **instance** decides those in the drop-in. The tarball
is extracted to `~/apps/<app>/<version>/` with `~/apps/<app>/current` pointing to the version in use, so units
refer to `%h/apps/<app>/current/...`.

## tools.toml

```toml
[[tool]]
name = "ripgrep"
channel = "release"
version = "14.1.1"
url = "https://github.com/BurntSushi/ripgrep/releases/download/{version}/ripgrep-{version}-aarch64-unknown-linux-gnu.tar.gz"
sha256 = "..."

[[tool]]
name = "some-node-cli"
channel = "npm"
package = "some-node-cli"
version = "3.4.5"                # installed into a user prefix with a committed lockfile

[[tool]]
name = "jq"
channel = "brew"

[npm.overrides]                  # npm's `overrides`: force a fixed transitive dependency that a tool still
tar = "8.1.10"                   # pins to a vulnerable version; remove it when the tool catches up
```

## Two clones on each host

Edit in a **working copy**; the **deployment clone** only receives `git pull`, and the links in `~/.local/bin`,
`~/.config/systemd/user` and the agents' config directories point into it. A change is live only after commit,
push and pull, which keeps the machine equal to what git says.
