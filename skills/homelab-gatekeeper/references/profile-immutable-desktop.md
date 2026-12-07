# Profile: immutable desktop

Image-based desktops: Fedora Atomic (Silverblue, Kinoite), Universal Blue (Aurora, Bluefin, Bazzite). The OS is a
read-only image updated atomically, with rollback at boot. Mode `inventory`, like a mutable desktop.

- **The system layer is the image.** Do not layer packages (`rpm-ostree install`) unless nothing else works
  (drivers, a VPN client the image lacks); every layered package slows updates and can break them. Prefer a
  different image variant that already ships what you need.
- **CLIs**: the ecosystem channel first, then Homebrew (Universal Blue images ship it ready), then a Distrobox.
- **GUI apps**: Flatpak, the native path on these systems.
- **Development**: a declared Distrobox (Universal Blue ships `distrobox` and Podman) with the toolchains and
  `-dev` packages; export only the commands you use on the host.
- **Updates**: the image updates itself on a schedule; `rpm-ostree status` shows the booted and pending
  deployments, and `rpm-ostree rollback` returns to the previous one. Flatpaks and Homebrew have their own update
  paths: the gatekeeper reports them, the owner decides.
- **Services**: systemd user units and rootless Quadlet containers, as on any profile; `/etc` and `/var` are
  writable and persistent, `/usr` is not.
