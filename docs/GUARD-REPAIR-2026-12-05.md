# Mail and Database Guard repair — 2026-12-05

## Confirmed live evidence

The operator first ran the probe on the central host, then confirmed the mail host as `vmi3717547`, `161.97.179.88`. On the mail host, `kella-agent` is active and reports `0.1.3-test`; `/var/lib/docker/volumes/mailplatform-maillogs/_data/mail.log` is **0 bytes**. Docker contains `mp-postfix`, `mp-dovecot`, `mp-rspamd` and `mp-postgres`. This establishes discovery and an empty file source, not working Mail Guard telemetry or configured database monitoring. The current recent-log counters/configuration-section check is a separate operator probe; do not invent its result.

The `.240` central server also reported agent `0.1.3-test`. Automated read-only SSH could not authenticate to central and timed out to mail; no live modifications were performed by the coding agent.

## Local fixes

- Invalid combined enum/attribute names and hexadecimal scores are rejected before queueing a filter page. Subject/reason/raw-attribute limits now match ingestion's UTF-16 counting. Invalid-page rejection retains the cursor for repair/replay.
- Equal-time conflicting observations show unresolved state rather than deriving revision order from a UUID. Policy/release checks refuse ambiguous or overflowing evidence windows. A later unambiguous provider observation resolves the conflict.
- Action history follows exact message/recipient identity across retained revisions while requiring access to each action's original evidence. A different customer's history stays hidden.
- Mail/Database pages explain missing sources. No mapped assets affects ownership attribution; it does not prevent server-level collection. Redis is explicitly outside the PostgreSQL/MySQL health adapter.
- Docker mail readiness changes trigger a coalesced facts refresh within one minute; failed facts uploads retry through that refresh. Unchanged discovery retains its six-hour interval.

## Versioned agent update

The prepared Linux amd64 release is `0.1.4-test` under `out/hosting-0.1.4-test/agent`. Its signed manifest covers the binary and update helpers. The archive and checksum are produced after final verification. The operator's existing trusted public key remains `/etc/kella-release/trusted-kella-release.pem`; its SHA-256 is `c3dfef62fa4728e0f28a04482c669563957621458d022e06dad06729f4816dfb`. The private signing key stays on the workstation.

Transfer the archive and checksum from Windows PowerShell to the existing releases directory:

```powershell
scp "D:\Kella\out\hosting-0.1.4-test\kella-agent-0.1.4-test-linux-amd64.tar.gz" "D:\Kella\out\hosting-0.1.4-test\kella-agent-0.1.4-test-linux-amd64.tar.gz.sha256" root@161.97.179.88:/opt/kella/releases/
if ($LASTEXITCODE -ne 0) { throw 'Agent archive transfer failed' }
```

On the confirmed mail host, verify using the already trusted old verifier before executing new helpers:

```bash
set -euo pipefail
ip -4 addr show | grep -Fq '161.97.179.88/' || { echo 'Wrong server'; exit 1; }
cd /opt/kella/releases
sha256sum -c kella-agent-0.1.4-test-linux-amd64.tar.gz.sha256
mkdir -p /opt/kella/releases/0.1.4-test
tar -xzf kella-agent-0.1.4-test-linux-amd64.tar.gz -C /opt/kella/releases/0.1.4-test
bundle=/opt/kella/releases/0.1.4-test/agent
trusted=/etc/kella-release/trusted-kella-release.pem
sh /opt/kella/releases/0.1.3-test/agent/verify-bundle.sh "$bundle" "$trusted"
sh "$bundle/update-agent.sh" --release-dir "$bundle" --release-public-key "$trusted"
/usr/local/bin/kella-agent --version
systemctl is-active kella-agent
```

The updater preserves configuration, enrollment/token, queued events and service limits. It retains the previous binary for rollback. It restarts Kella only. This update alone does not configure sources or confirm that the dashboard has received their events.

## Mail source configuration

First confirm recent Docker Dovecot login records and the existing source sections using the redacted operator probe. If no `mailDocker` section exists, add the following root-level section to the existing `/etc/kella/agent.yaml` without replacing its other settings:

```yaml
mailDocker:
  socket: /var/run/docker.sock
  sources:
    - name: mp-dovecot
      service: dovecot
```

Use a protected staged copy, validate it with the updated agent (`--config <staged-path> --validate-config`), then replace the configuration atomically and restart `kella-agent`. Retain the previous protected configuration for rollback. Never append a duplicate YAML section. Confirm source readiness within a minute and a real normalized login event in the dashboard. A readable quiet source can be enabled without an observed login; those are separate checks.

This supplies Dovecot authentication metadata. Postfix sending/queue evidence still requires its actual active source, and spam/phishing verdicts or quarantine controls still require the generic filter bridge. Host-only Postfix/Dovecot remediation checks do not establish support for changing a customer's containerized mail services.

## Database source configuration

The collector runs only for explicit `databases` entries; discovering PostgreSQL or Redis does not start it. A PostgreSQL example uses `name: mail-db`, `engine: postgresql`, `dsnEnv: KELLA_DB_MONITOR_DSN`. Keep a dedicated read-only login's connection string privately in the agent service environment, not in the dashboard or chat. The host agent must reach the actual database socket/network endpoint; a Docker container name alone is not normally resolvable from the host. Verify network/TLS and `CONNECT` permissions for the chosen database.

Health observations contain status, server TLS/listener configuration and connection counts. PostgreSQL authentication evidence additionally requires its dedicated supported log; MySQL uses its supported host cache. Redis health is unsupported. Map a `Database` asset with the exact configured source name for ownership attribution. Health should arrive every minute and is displayed as current for 15 minutes. No source is considered live merely because this example exists.

## Verification register

Local Release build passed with warnings as errors. The complete backend suite passed **222/222**, no failures/skips, in 15.93 minutes, including the new conflict/history/privacy regressions and existing real PostgreSQL, NATS, Postfix/Dovecot and native-agent flows. Log: `out/issue-review-full.log`.

Go formatting/vet/all native tests and the Linux amd64 build passed. The Linux Docker-mail readiness and replay test binary passed three tests, including the new real poll-to-facts readiness check. Web build/lint/7 unit tests passed. Chrome covered ambiguous message/health controls and missing Mail/Database setup, alongside existing approval, isolation, export, mobile and error-state flows. New screenshots are in `out/mail-security-browser/`.

Live agent update, Docker source activation, current mail events and database health remain pending until the operator returns their results. The local signed archive is verified separately against the existing trusted public key before transfer; it does not establish live telemetry.
