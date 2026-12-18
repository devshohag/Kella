# AppSumo listing copy — draft (domain/support email to finalize)

**Name:** Kella Lite
**Headline:** fail2ban + monitoring — SSH attacks blocked automatically on
every Linux server, downtime alerts in seconds.
**For:** Freelancers, agencies and small hosting teams running 2–25 VPS
without a security person. Not another uptime checker: the agent on your
server blocks attacks like fail2ban, and the same dashboard does the
monitoring — replacing fail2ban config files + an uptime tool + a server
monitor.

## Description
Paste one command on any of 29 supported Linux versions — Debian, Ubuntu, AlmaLinux, Rocky, RHEL, CloudLinux, Fedora, Amazon Linux, openSUSE and more. Within a minute Kella is
watching it: SSH brute-force attacks are blocked at the firewall
automatically, and you get a Telegram/email/Slack/Discord/Teams/Google Chat/PagerDuty/Opsgenie alert with a
one-tap unblock. Import your existing UptimeRobot monitors with a read-only
API key (used once, never stored), JSON or CSV. Down alerts are confirmed from a second location before alerting, so a network blip does not page you. <!-- Internal: secondary checker deploy to a second region is pending before public launch; do not submit until deployed. --> The same dashboard watches your websites (uptime + public
status page), cron jobs (heartbeat pings), SSL certificates and domains
(expiry warnings 30/7/1 days ahead) and your server IPs against 36 DNS blacklists (SpamCop, Barracuda, UCEPROTECT, PSBL and more).
CVE Watch checks your OpenSSH, nginx, Apache, PHP, MySQL/MariaDB, PostgreSQL, Docker, OpenSSL and kernel versions against the CISA known-exploited vulnerabilities catalog and alerts you when a package matches — labelled honestly as a version mention or a product-level match, because distro backports can already be patched. Every Monday a short report tells you how many attacks were stopped and what needs attention. Every incident starts with a free plain-language sentence — who attacked, how often, what Kella did. Optional AI, bring your own key (Claude/GPT/Gemini/
OpenRouter/custom), adds deeper one-click explanations, an AI
summary in the weekly report, and a read-only MCP endpoint for your own AI
assistant. AI runs on your provider account — no markup — and protection
works the same with AI off; blocking decisions stay deterministic. No raw logs or file contents ever leave your server —
only event summaries and IPs.

## Tiers (owner-decided 2026-12-18; regular = direct-sale price after launch)
| | Tier 1 $49 (regular $149, save 67%) | Tier 2 $119 (regular $399, save 70%) | Tier 3 $199 (regular $649, save 69%) |
|---|---|---|---|
| Servers | 3 | 10 | 25 |
| Monitors | 30, 1-min | 75, 1-min | 200, 1-min |
| History | 30 days | 90 days | 180 days |
| Members | 2 | 5 | 25 |
| Alerts (Telegram/email/Slack/Discord/Teams/Google Chat/PagerDuty/Opsgenie/webhook) | ✓ | ✓ | ✓ |
| Weekly report | ✓ | ✓ | ✓ + your logo |
| Web attack analysis | — | ✓ | ✓ |
| Failed systemd service + Docker container alerts | ✓ | ✓ | ✓ |
| Keyword + response-time checks | ✓ | ✓ | ✓ |
| Maintenance windows + alert reminders | ✓ | ✓ | ✓ |
| CVE Watch (CISA known-exploited matching) | ✓ | ✓ | ✓ |
| Plain-language incident explanations | ✓ | ✓ | ✓ |
| AI explanations + weekly AI summary + MCP (your own API key) | ✓ | ✓ | ✓ |
| Two-location down confirmation | ✓ | ✓ | ✓ |
| UptimeRobot / JSON / CSV monitor import | ✓ | ✓ | ✓ |
| Alert channels | 9 | 9 | 9 |

## FAQ answers
- **OS?** Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64). Windows/mail/voice/Kubernetes are
  in full Kella (monthly).
- **Check locations?** Down alerts are confirmed from a second location
  before alerting. Big uptime services check from more locations; Kella
  combines confirmation with blocking attacks on the server itself.
- **Import from UptimeRobot?** Yes — API key (never stored), JSON or CSV,
  with preview and duplicate skipping. Ping monitors cannot be imported.
- **Card needed to activate?** No.
- **Wrong block?** One-tap unblock, automatic expiry, and allowlisted or recently successful SSH-login IPs are never auto-blocked.
- **Data collected?** Event summaries + IPs, never raw logs/file contents.
- **Does AI cost extra?** Only what your own provider charges for your key.
  Kella adds no AI fee, and everything works without AI.
- **Upgrade later?** Yes, in your AppSumo account; limits rise instantly.
- **Support?** Email + deal-page Q&A, 24h response target at launch.

## Assets
Landing page has an interactive demo (labeled demo data) plus a full-demo
link to set once the domain is final. A 71-second captioned demo video
(`kella-demo-video.mp4`, poster `kella-demo-poster.png`, labeled demo data)
is produced: problem → one-command install → servers → auto-block incident →
monitors → CVE Watch → BYOK AI → pricing. Host both files on the Lite domain,
set `DEMO_VIDEO_URL` / `DEMO_VIDEO_POSTER` in `lite/landing/index.html`, and
upload the same video to the AppSumo listing media. A real-attack proof video
(paste command → server appears → real attack → blocked → phone alert →
unblock) is still required before claiming proof — see
`lite/LAUNCH-QUALITY-GATES.md`. Screenshots (Overview, blocked-attack
incident with plain-language line, Servers with resource/CVE pills,
Monitors/status page, Telegram alert, weekly report email), support email
and legal entity for privacy/terms still to finalize.
