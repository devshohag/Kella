# Kella Lite — FAQ

**Which operating systems?** Debian 11/12/13, Ubuntu 20.04/22.04/24.04 and AlmaLinux/Rocky/RHEL 8/9/10 (Linux agents
only in Lite). Windows, mail, voice and Kubernetes guarding are part of
full Kella. Lite does include read-only Docker container-down alerts and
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
blocked, and neither is our cloud address.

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
