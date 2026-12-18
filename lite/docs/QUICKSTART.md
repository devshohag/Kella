# Kella Lite — Getting started (3 steps)

## 1. Create your account
Activate from AppSumo (or sign up directly): name, email, password — no card. Direct signups verify their email first (link expires in 48 hours; server enrollment stays locked until then). AppSumo buyers are already verified by AppSumo.
Set up two-factor authentication (TOTP) at first login; it protects the
controls that can block IPs on your servers.

## 2. Install the agent (one command)
In the dashboard, **Servers → Create install command**, then run the command
it shows you on your server as root (Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64); amd64/arm64):

```bash
curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --key <your-enrollment-key>
```

On CloudLinux (cPanel hosting) the agent runs as root outside
CageFS/LVE and does not modify customer cages. On end-of-life CentOS 7,
CloudLinux 7 or Amazon Linux 2 the installer warns loudly and continues
best-effort; without nftables the server is monitor-only (alerts work,
auto-block unavailable) rather than failing.

That is the whole install. The installer checks your OS (Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64);
amd64/arm64), installs any missing prerequisites with apt/dnf, downloads the signed agent release, verifies its
signature before installing anything, enrolls the server, and starts the
`kella-agent` systemd service. Your server appears in the dashboard within a
minute. Running the same command again upgrades or repairs the agent.

Diagnostics: `curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --diagnostics`
Uninstall: `curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --uninstall`
(config, token and queued events are preserved).

## 3. Turn on alerts and monitors
- **Alerts:** connect Telegram and/or email; Slack, Discord and signed
  webhooks are under Alerts → Channels. Send a test alert to confirm.
- **Monitors:** add your websites (HTTP/TCP), enable the public status page
  if you want one, and add a heartbeat monitor for cron jobs — ping its URL
  from the job, we alert if the ping stops.
- **Allowlist:** the install flow pre-fills your current IP and, with your confirmation, adds it to the never-block allowlist and the new agent config. Add other office/home IPs on the Servers page. An IP that successfully logged in over SSH in the last 30 days is also alert-only, never auto-blocked.

That's it. SSH brute-force attacks are blocked automatically; you get an
alert with a one-tap unblock, and a weekly "attacks stopped" report.
Failed systemd services (for example nginx or MySQL crashing) also alert
automatically, with no setup.

**Docker servers:** if Docker is installed, container-down alerts turn on
automatically — the agent detects the standard Docker socket
(`/var/run/docker.sock`) and only reads container state; it never starts,
stops or changes containers. The default install runs the agent as root
(it reads protected logs and manages the firewall), so no extra Docker
permission step is needed. If you run rootless Docker or a custom socket
path, or you have hardened the agent to a non-root user, container alerts
stay off until that user can read the socket — note that access to the
Docker socket is effectively root-equivalent, so only grant it deliberately.
Containers you stopped on purpose do not alert; only a container that was
running and then exits or restart-loops does.
