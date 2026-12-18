# Kella Lite — FAQ

**Which operating systems?** Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64) (Linux agents
only in Lite; amd64/arm64, systemd required). End-of-life CentOS 7,
CloudLinux 7 and Amazon Linux 2 install best-effort: monitoring and alerts
work, and if nftables is unavailable the server runs monitor-only
(automatic IP blocking unavailable, shown in the dashboard) instead of
failing to install — please still plan an OS upgrade, those releases get
no security updates. Not supported: Alpine (no systemd), Arch (rolling
release), FreeBSD (not Linux). Windows, mail, voice and Kubernetes
guarding are part of full Kella. Lite does include read-only Docker container-down alerts and
failed systemd service alerts on your Linux servers.

**Do Docker container alerts need setup?** No. If Docker is installed, the
agent detects the standard socket and watches container state read-only —
it never starts, stops or changes containers, and containers you stopped
on purpose do not alert. Rootless Docker or a custom socket path may need
the socket made readable to the agent; Docker socket access is effectively
root-equivalent, so grant it deliberately.

**How heavy is the agent?** One small Go binary under systemd. It sends a
heartbeat and summarized events (gzip, queued on disk during network drops).
It does not ship raw logs or file contents.

**What data do you collect?** Event summaries and IP addresses — for example
"12 failed SSH logins from 203.0.113.9" — plus server metrics (CPU/RAM/disk),
monitor results and expiry dates. See PRIVACY.md.

**A block was wrong. Now what?** Unblock in one tap from the alert or the
incident page. Add your own IPs to the allowlist; allowlisted IPs are never
blocked, and neither is our cloud address. The same protection applies
automatically to an IP that successfully logged in over SSH on that server in
the last 30 days: you still get an alert, but Kella will not auto-block a
possible owner/admin address. Every block also expires automatically
(24 hours by default; repeat offenders escalate).

**How do tiers work?** Tier 1/2/3 = 3/10/25 servers, 10/30/100 monitors,
14/30/90 days of history, 1/3/10 team members. Upgrade any time in your
AppSumo account; limits apply to adding new servers, existing ones keep
being guarded.

**What happens if I refund?** Your dashboard becomes read-only for 7 days
(agents keep guarding), then new events stop being accepted. Reactivating
restores everything.

**Do alerts cost extra?** Telegram, email, Slack, Discord and webhook alerts
are included. There is no per-alert fee.

**Can I get a status page?** Yes — a public page per account showing monitor
status and uptime only (never targets, IPs or errors). You can disable it
any time.
