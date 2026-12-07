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

The current Docker mail hotfix release is `0.1.6-test` under `out/hosting-0.1.6-test/agent`. It includes both the numeric Docker API timestamps and Dovecot `Info:` authentication parsing. Its signed manifest covers the binary and update helpers. The archive and checksum are produced after final verification. The operator's existing trusted public key remains `/etc/kella-release/trusted-kella-release.pem`; its SHA-256 is `c3dfef62fa4728e0f28a04482c669563957621458d022e06dad06729f4816dfb`. The private signing key stays on the workstation.

Transfer the archive and checksum from Windows PowerShell to the existing releases directory. The operator's direct workstation-to-mail SSH connection timed out; the tested relay route is workstation → `.240` → `.88`:

```powershell
scp "D:\Kella\out\hosting-0.1.6-test\kella-agent-0.1.6-test-linux-amd64.tar.gz" "D:\Kella\out\hosting-0.1.6-test\kella-agent-0.1.6-test-linux-amd64.tar.gz.sha256" root@103.169.160.240:/opt/kella/releases/
if ($LASTEXITCODE -ne 0) { throw 'Agent archive transfer failed' }
```

From an SSH shell on `.240`, relay both files using `scp -o ConnectTimeout=15` to `root@161.97.179.88:/opt/kella/releases/`, then SSH to `.88`. Use the existing verified SSH identities and enter passwords interactively.

On the confirmed mail host, verify using the already trusted old verifier before executing new helpers:

```bash
set -euo pipefail
ip -4 addr show | grep -Fq '161.97.179.88/' || { echo 'Wrong server'; exit 1; }
cd /opt/kella/releases
sha256sum -c kella-agent-0.1.6-test-linux-amd64.tar.gz.sha256
mkdir -p /opt/kella/releases/0.1.6-test
tar -xzf kella-agent-0.1.6-test-linux-amd64.tar.gz -C /opt/kella/releases/0.1.6-test
bundle=/opt/kella/releases/0.1.6-test/agent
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

### Central application update — 2026-12-07

Operator-provided output confirms that `103.169.160.240` verified the central archive checksum and release signature, then loaded the Linux amd64 API, Worker and Web images. The active Compose directory remains `/opt/kella/releases/0.1.3-test/central`; the saved configuration's API Data Protection bind mount was checked before changing `KELLA_VERSION` to `0.1.4-test`. All three application containers report the new tag and healthy status. Public `/health` returned `{"status":"ok"}` and the public Web entry point's SHA-256 matched the packaged build: `a63c9b1fa66858dab6550bfba4dc68f3c8e92c1378532a74ab107e89944704e9`.

This verifies the application update and public HTTP checks from the operator's output. Owner login/session continuity, actual Mail/Database telemetry, provider calls and full production acceptance remain unverified. The mail agent's subsequent update is recorded below; the central host's agent update is still pending.

### Mail agent update — 2026-12-07

The workstation's direct SSH connection to `.88` timed out. The operator successfully relayed the signed agent archive through `.240`, then connected to `.88` from that host. Operator output confirms the pinned archive and trusted-public-key checksums, manifest signature and file checks passed. The updater validated the existing configuration and reported `Kella agent updated to 0.1.4-test.` The installed binary reports `0.1.4-test`, the service is active, and its startup log on `vmi3717547` reports that version with `dryRun=true`. This verifies the agent update and startup, not live mail events or configured database monitoring.

### Mail source probe — 2026-12-07

The subsequent operator probe reports 119 GiB available on the root filesystem (39% used), and both `mp-dovecot` and `mp-postfix` running with the `json-file` Docker log driver. The line-based configuration probe printed `False` for `mailDocker`, `mailFilter` and `databases`, but that probe recognizes plain YAML keys only. The installer writes JSON (also valid YAML) into `agent.yaml`; therefore those booleans do not establish that the sections are absent. Parse JSON keys or inspect YAML safely before editing or diagnosing source configuration. In a bounded sample of up to 1,000 rows from the preceding 15 minutes, Dovecot returned 397 rows, including four recognized authentication-failure lines and zero recognized login-success lines; Postfix returned zero rows. Counts describe that sample only. Dovecot is an evidenced Docker log source to enable; source activation and delivery of new normalized events remain pending. A quiet Postfix sample does not establish a logging failure.

### Dovecot source configuration — 2026-12-07

Operator output confirms the staged `mp-dovecot` Docker mail source configuration was prepared and validated by the installed agent, then activated with a Kella agent restart. The service reported `active`. The protected prior configuration is `/etc/kella/agent.yaml.before-docker-mail.20261207164705.605866`. This verifies configuration and service startup only; the collector checkpoint, readiness reported to central Kella, and a newly observed mail event still need verification. No Postfix, filter or database source is established by this step.

### Docker log request hotfix — 2026-12-07

After source configuration, the operator's screenshots showed the mail server online but `Mail log: degraded` with no recent mail events. Its journal repeatedly reported `mail container log request failed` for `mp-dovecot`. Code review found RFC3339 dates being sent directly in the Engine log API's `since`/`until` query. Docker's CLI converts such dates to Unix seconds/nanoseconds first; the daemon's timestamp parser requires that numeric form. The previous HTTP fixture did not enforce this contract.

The agent now sends exact Unix seconds/nanoseconds and retains typed HTTP status codes without logging daemon response bodies or arbitrary transport errors. A stricter fixture reproduces the old failure; timestamp precision, TTY/multiplexed reads and error-privacy tests pass with the fix. The actual fixed collector also read its owned disposable fixture through local Docker Engine 29.9.2 using API v1.44. The fixture was removed afterward. Live installation and readiness/event results are recorded separately below. Central images need no update for this agent-only change.

Current complete verification: Release build with warnings as errors passed; **222/222 backend tests passed**, no failures/skips, in 8.14 minutes (`out/docker-mail-hotfix-backend-tests.log`). Native Go formatting/vet/all tests, Linux cross-vet/build, five Linux Docker collector tests including the real Engine read, three Linux agent readiness/replay tests, and Web build/lint/seven tests passed. The signed artifact's checksum and executable/update verification are retained with its build receipt under `out/hosting-0.1.5-test/`.

### Hotfix installation on mail host — 2026-12-07

The operator relayed the `0.1.5-test` archive through `.240` to `.88`. The reported update output confirms the pinned archive and trusted-public-key hashes, manifest signature and all payload hashes passed. The updater validated the existing configuration, reported the update succeeded, and the installed binary returned `0.1.5-test` with the service `active`.

The subsequent live probe returned `container_identity_recorded: True`, `checkpoint_advanced: True`, and `checkpoint_lag_seconds: 5.5`. Logs for the current agent process show successful facts reports at 17:28:30 and 17:29:31 in the mail host's timezone, with no matching collector/upload failure in the returned selection. This establishes that the fixed Docker mail reader is progressing and reporting facts. It does not establish that a recognized mail event was persisted centrally or displayed in Mail Guard. A fresh mail-login test and scoped central event count are the next checks.

### Central source status and event check — 2026-12-07

The scoped read-only central query returned `source.mail_docker.mp-dovecot = enabled` for `vmi3717547`, with `LastSeenAt = 2026-12-07 16:39:00.69838+00`. The mail event aggregation for that server and organization returned zero rows in the preceding 15 minutes. This confirms the central source-readiness update; it does not confirm event parsing, receipt or worker processing. No sanitized new-login record has yet been supplied. Next checks distinguish actual authentication record availability/format from upload or processing failures before assigning a cause.

### Dovecot Info-prefix hotfix — 2026-12-08

The operator's bounded mail-log probe returned `/dev/stderr` for `log_path` and `/dev/stdout` for `info_log_path`. Among 401 sampled lines from the preceding 15 minutes, the redacted shape summary found 30 IMAP login-success records and six authentication-failure records with the `Info:` level marker and supported user/IP fields. The local queue snapshot was empty and no matching upload/queue error appeared in the returned current-process journal. The existing parser required `imap-login: Login:` or an immediate failure marker and therefore discarded this observed direct-log form.

The parser now accepts one optional `Info:` marker in the existing Dovecot authentication prefix, preserving legacy syslog support, event fields and replay identity. Captured samples from an isolated Dovecot 2.3.19.1 producer cover success and failure; table-driven tests also cover POP3/submission and reject unrelated, diagnostic and incomplete authentication messages. Docker checkpoint/replay tests now run both prefix forms. The tagged native agent test verified actual Dovecot → Docker Engine → parser → disk queue → gzip HTTP test receiver, including a deliberately failed upload, retained events and unchanged retry IDs. The disposable Dovecot producer was removed after verification.

Current verification passed: Release build with warnings as errors; **222/222 backend tests**, no failures/skips, in 7.71 minutes (`out/dovecot-info-backend-tests.log`) using a mail fixture containing the freshly compiled `0.1.6-test` Linux agent; all native Go checks and Linux vet with native test tags; parser positive/negative samples; four Linux Docker agent tests including real Dovecot queue/upload/retry; and Web build/lint/seven tests. This parser-only release preserves production configuration/checkpoints and does not automatically reimport earlier records that were already passed while unrecognized. A new real login after the live agent update remains required. Signed archive and update/rollback results are retained with the release build receipt under `out/hosting-0.1.6-test/`.

### Previous complete regression — 2026-12-05

Local Release build passed with warnings as errors. The complete backend suite passed **222/222**, no failures/skips, in 15.93 minutes, including the new conflict/history/privacy regressions and existing real PostgreSQL, NATS, Postfix/Dovecot and native-agent flows. Log: `out/issue-review-full.log`.

Go formatting/vet/all native tests and the Linux amd64 build passed. The Linux Docker-mail readiness and replay test binary passed three tests, including the new real poll-to-facts readiness check. Web build/lint/7 unit tests passed. Chrome covered ambiguous message/health controls and missing Mail/Database setup, alongside existing approval, isolation, export, mobile and error-state flows. New screenshots are in `out/mail-security-browser/`.

The central host's agent update, centrally persisted/displayed mail events, other mail sources and database health remain pending until the operator returns their results. Successful Docker reading and facts reporting do not establish end-to-end mail event delivery.
