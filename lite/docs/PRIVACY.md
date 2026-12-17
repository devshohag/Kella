# Privacy Policy — DRAFT, needs legal review before launch

_Last updated: <date>. Operator: <legal entity, address — owner to fill>._

## What we collect
- **Account data:** name, email, password hash, TOTP secret, team members.
- **License data:** AppSumo license key, tier and lifecycle events.
- **Server event summaries:** timestamps, event types (e.g. failed SSH
  login), source IP addresses, usernames attempted, and counters. We do
  **not** collect raw log files or file contents (SPEC §18).
- **Server metrics:** hostname, OS, CPU/RAM/disk usage, public IP, agent
  version, detected services.
- **Monitor data:** URLs/hosts you ask us to check, check results, SSL and
  domain expiry dates, heartbeat ping times, IP blacklist verdicts.
- **Alert destinations:** Telegram chat id, email addresses, Slack/Discord/
  webhook URLs you configure (webhook secrets are stored for signing and
  never shown back).

## Why
To guard your servers, send the alerts you configured, show your dashboard
and reports, enforce plan limits, and provide support.

## Retention
Event history is kept for your plan's history window (14/30/90 days), then
deleted by a daily retention job. Account and license records are kept while
your account exists. After a refund/deactivation, data is kept through the
7-day grace period and then deleted on request or per our schedule.

## Sharing
We do not sell personal data. Sub-processors: <hosting provider, email
provider — owner to list>. AppSumo receives only license lifecycle
acknowledgements, not your server data.

## Your rights
Access, correction, export and deletion requests: <support-email>. If you
are in the EEA/UK, GDPR rights apply; lawful basis is contract performance
for the service and legitimate interest for security logging.

## Security
TLS in transit, hashed passwords and tokens, signed agent commands,
per-organization data isolation with database row-level security, audit logs.
