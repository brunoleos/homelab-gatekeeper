# Profile: server

Headless Linux server or VPS. Mode `strict`: everything that runs is declared.

- **Exposure**: nothing listens beyond loopback except SSH (ideally reachable only through the VPN) and the VPN
  itself. Public exposure is a deliberate, reviewed decision per service.
- **Memory is the scarcest resource**: every service has `MemoryMax`, heavy batch jobs run in transient units
  with their own limit, and the sum of limits is checked against the RAM. Never compile large projects on a
  small server: build in CI and deploy the artifact.
- **Cloud provider**: do not create or resize cloud resources from the host; keep no cloud admin credentials on it.
  Free-tier quotas are part of the policy (the instance README records them).
- **Recovery**: a tested out-of-band way in (provider console, emergency key) before any change to SSH, VPN or
  firewall, and before major OS upgrades. In-place OS upgrades run in a `tmux` session over SSH, never from an
  agent session that the upgrade will restart.
- **Updates**: automatic security updates are reasonable; reboots are scheduled and verified.
- **Desktop formats** (Flatpak, AppImage) do not apply.
