# Profile: desktop

Mutable Linux desktop (Ubuntu, Fedora Workstation, Debian, Arch...). Mode `inventory`: declared things are
enforced, everything else is listed and left to the owner.

- **What belongs in the instance**: what you would want back, identical, after reinstalling: services and timers,
  anything touching security (listeners, SSH, secrets), expensive-to-rebuild environments (a development
  Distrobox), and tools you want identical across machines.
- **What stays out (tolerated or just inventoried)**: apps you try from the software store, things with their own
  sync (browsers, accounts), experiments, tools you deliberately let update themselves.
- **GUI apps**: Flatpak (`--user`) first, AppImage with sha256 second, distribution packages for apps that need
  deep integration.
- **Exposure**: a desktop should listen on nothing beyond loopback. Development servers bind `127.0.0.1`.
- **Services in the user session** (sync clients, local AI runners) are systemd user units like on a server,
  with `MemoryMax`, so a runaway process cannot freeze the session.
