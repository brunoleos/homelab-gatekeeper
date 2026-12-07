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
```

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
```

## Two clones on each host

Edit in a **working copy**; the **deployment clone** only receives `git pull`, and the links in `~/.local/bin`,
`~/.config/systemd/user` and the agents' config directories point into it. A change is live only after commit,
push and pull, which keeps the machine equal to what git says.
