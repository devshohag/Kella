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

### Info-prefix agent installed on mail host — 2026-12-08

Operator output confirms the pinned `0.1.6-test` archive checksum, trusted-public-key fingerprint, release signature and payload hashes all passed on `.88`. The updater validated the existing configuration and reported `Kella agent updated to 0.1.6-test.` The binary reports `0.1.6-test` and the service is active. Startup at `2026-12-07T23:48:21+01:00` reports `dryRun=true`; the current process reports facts successfully three seconds later. No collector/upload warning appears in the supplied selection. The subsequent central event result is recorded below.

### Live authentication delivery confirmed — 2026-12-08

The operator's scoped central query for `vmi3717547` returned **six `mail.auth_succeeded` events** in the preceding 15 minutes, with latest event timestamp `2026-12-07 22:50:41.048643+00` (2026-12-08 04:50:41 Asia/Dhaka). This confirms the production Dovecot authentication records are now parsed, uploaded and persisted centrally after `0.1.6-test`. No mailbox addresses or raw log bodies were requested or printed. Dashboard rendering and the live failure/detection/response paths are separate acceptance checks; this sample contains successful authentication events only.

### Dashboard authentication display confirmed — 2026-12-08

The operator's Mail Guard screenshots now show both successful and failed login series in the 24-hour chart and recent `mail.auth_succeeded`/`mail.auth_failed` events. This confirms live authentication collection, central persistence and dashboard rendering after `0.1.6-test`; the failed-authentication path is now observed as an event too. The chart labels a successful-login peak of 22; this is not a total-count claim. Customer/asset cells remain unmapped. Postfix queue history reports no samples and sending-IP reputation has no recorded checks, so those source/setup flows remain separate. No live detection threshold, containment or destructive action was verified by these screenshots.

### PostgreSQL source preflight — 2026-12-08

The operator's parsed configuration probe reports zero database sources. `mp-postgres` is running PostgreSQL 17.6 with database `mailplatform`. Port `5432/tcp` is not published to the host; reported container addresses are `172.30.40.2` on `mailplatform-egress` and `172.30.20.3` on `mailplatform-internal`. Server settings report `listen_addresses = *` and `ssl = off`; default certificate filename alone is not evidence of TLS. No database monitoring credential or source has been provisioned by this preflight. The next read-only checks establish host reachability, socket sharing and applicable authentication rules before selecting a dedicated monitoring connection. Keep the existing mail/database services running and report the observed TLS state honestly.

### PostgreSQL connection and monitoring setup preparation — 2026-12-08

The operator confirmed both private database addresses are reachable from the host, using client addresses `172.30.20.1` and `172.30.40.1`. Neither container network has a static `IPAMConfig`. The only reported mount is the PostgreSQL data directory; its `/var/run/postgresql` Unix socket is not shared with the host. The observed HBA rules use trust for local sockets/loopback and SCRAM for other TCP clients. Select the current `mailplatform-internal` address for monitoring; container recreation can change it and requires connection revalidation.

A one-time operator helper is prepared locally at `out/db-monitor-20261208/prepare-monitor.py`. It checks the mail host and existing configuration, discovers the internal address, refuses existing monitoring credentials/roles, creates a dedicated limited login with connection/time limits and a read-only default, and grants only `CONNECT`. It generates the password privately and uses psql `\password` (libpq hashing) rather than putting plaintext in SQL or command arguments. It rejects pre-existing PUBLIC application-table access and tests the exact health-query fields before saving a root-only service environment file. A read-only default is not an immutable permission boundary; application privileges are not granted. This first helper does not yet change agent configuration or restart services.

Local verification used an owned, network-isolated PostgreSQL 17 fixture: actual SCRAM login and the health query passed; an incorrect password was rejected; superuser/create-role/create-database/replication/RLS-bypass privileges were absent; the password did not appear in returned output; rerunning refused the existing setup; and a fixture PUBLIC table grant caused refusal and cleanup of the new role/credential. No live monitoring credential, source activation or `database.health` delivery is established by this local test. The proposed private-bridge connection uses the observed existing `ssl=off`; it does not enable TLS or publish port 5432.

### Live monitoring setup refused PUBLIC relation access — 2026-12-08

The operator verified the helper checksum on `.88` and ran it. It returned `Setup stopped: Existing PUBLIC grants expose application tables; stopped`. The helper's relation check covers ordinary/partitioned tables, views, materialized views and foreign tables outside the system schemas. Extension-owned statistics views also match this check, so that message alone does not identify an application-data exposure. A read-only ACL/extension-membership query is required before deciding whether to refine the helper or repair actual application privileges. Do not remove PUBLIC grants wholesale or bypass the check based on this message. The helper attempts to remove its new role/credential on this path; confirm the role/file are absent. Agent configuration and service startup have not been changed, and Database Guard is not yet live.

### Statistics-view false positive identified and corrected locally — 2026-12-08

The operator's live ACL probe returned exactly two PUBLIC-readable objects: `public.pg_stat_statements` and `public.pg_stat_statements_info`, both views belonging to the `pg_stat_statements` extension, each with SELECT only. No application relation appeared in that result. The monitoring role and credential file were absent, confirming the previous helper's cleanup. Database health remains unconfigured.

The corrected one-time helper at `out/db-monitor-20261208/prepare-monitor-v2.py` accepts only these exact public-schema view names with genuine extension membership and SELECT-only access. It does not exempt other extension objects or grant additional permissions. Its diagnostic now describes relation privileges rather than assuming application tables. The [PostgreSQL extension documentation](https://www.postgresql.org/docs/17/pgstatstatements.html) explains ordinary-role query-text restrictions; a local native fixture also verified other users' query IDs remained null and query text was the fixed `<insufficient privilege>` placeholder, without returning any SQL text to chat.

An isolated PostgreSQL 17 fixture loaded the real extension and reproduced the original failure. The corrected helper passed SCRAM login, health observations, role privilege/connection limits, password privacy and rerun protection. Negative cases still refused a PUBLIC application table, extra INSERT on a genuine statistics view, another view attached to that extension, and a same-name view without extension membership. Each refusal removed the newly created role and credential. A checksum-guarded patch produces exactly the tested candidate (`b88185304ceabcdb8451ffc3ca6216a15b3f85497227ef149603b71836d3afbc`) from the previously verified v1 helper and preserves the old file. Live v2 execution and agent-source activation remain pending operator output. Existing application ACLs and mail/database service configuration are unchanged by this correction.

### Live monitoring credential prepared — 2026-12-08

The operator successfully built the checksum-verified v2 helper on `.88` and ran it. Its observation returned database `mailplatform`, status `available`, TLS `off`, 29 connections and read-only `on`. The helper confirmed that the monitoring credential was prepared and agent configuration remained unchanged. This verifies the dedicated login and health query from the container-side TCP client; host-agent activation, central `database.health` receipt and dashboard rendering remain pending. The connection count is this observation only, not a capacity assessment.

### Live Database source activated — 2026-12-08

The operator added PostgreSQL source `mail-db` using `KELLA_DB_MONITOR_DSN` from the protected service environment file. Candidate configuration validation and Kella-only restart succeeded: the returned output reports `Database source configured: mail-db` and `Kella agent: active`. The previous configuration is `/etc/kella/agent.yaml.before-database.1796687455984567436`. This confirms configuration/startup; central health-event receipt, host-side database availability and dashboard inventory still require verification.

### Live Database health delivery confirmed — 2026-12-08

The operator's organization/server-scoped central query returned three `database.health` observations for `vmi3717547` / `mail-db`, at `2026-12-07 23:51:04.315342+00`, `23:52:03.500078+00` and `23:53:03.406141+00`. All report `available`; connection counts are respectively 12, 11 and 11. This confirms host-agent database connectivity, recurring collection, upload and central persistence. Dashboard rendering remains a separate check.

All three observations report TLS `off`, listener scope `all-interfaces` and authentication source `unsupported`. Listener scope reflects PostgreSQL's `listen_addresses=*`; the earlier preflight showed no published Docker database port, so this is not proof of public internet exposure. No PostgreSQL authentication log is configured; authentication-failure collection or detection is not established by the health events. Existing Dovecot mail-authentication verification is separate.

### Live Database dashboard confirmed — 2026-12-08

The operator's Database Guard screenshot selects `vmi3717547` and shows inventory target `mail-db`: PostgreSQL available, 11 connections, TLS off, all-interface listener and last observation 37 seconds earlier. Together with the scoped central events, this verifies live database health collection, central persistence and dashboard rendering. Recent activity is empty and authentication source remains unsupported; no PostgreSQL authentication-failure collection or detection has been verified. Next inspect the existing logging settings before selecting a compatible dedicated authentication log, preserving the mail platform's logging and service operation.

### Live PostgreSQL authentication-source preflight — 2026-12-08

The operator reports PostgreSQL `log_destination=stderr`, `logging_collector=off`, `log_line_prefix=%m [%p] `, `log_connections=off`, and `log_min_messages=warning`; all returned `pending_restart=false`. Current agent PostgreSQL authentication collection follows an explicit host file and requires SQLSTATE in its supported prefix. The native Docker log adapter currently handles mail sources only. Therefore this database's container stderr is not yet a supported authentication source through configuration alone. Preserve the verified health connection. Establish the Docker logging interface before implementing or selecting a bridge; do not call a missing authentication source active or alter the mail platform's log prefix blindly.

### Docker PostgreSQL authentication transport identified — 2026-12-08

The operator confirmed `mp-postgres` uses Docker's `json-file` driver. Its daemon-managed log resides under the current container ID. Prefer bounded inspect/log API reads, with persistent container identity and replay checkpoints, rather than following that implementation-specific path directly. Existing mail transport code supplies bounded Engine reads, but a PostgreSQL adapter still needs authentication-format verification, a scoped configuration option, durable event IDs and readiness reporting. The current PostgreSQL prefix omits SQLSTATE, so the existing file parser cannot be assumed to recognize these records. No new agent build or authentication-source activation has occurred in this step; collect a redacted record-shape summary before implementing the supported parser contract.

### Docker PostgreSQL authentication adapter — local verification, 2026-12-08

The operator generated one deliberately failed SCRAM login for the dedicated monitoring role and returned a redacted shape summary: expected authentication failure true, one recognized default-prefix FATAL, SQLSTATE absent. The agent now supports explicit `authDockerSocket` / `authDockerContainer` on a PostgreSQL source. It performs bounded Engine GET reads, persists container identity and inclusive timestamp checkpoints, and saves normalized events before advancing. Stable IDs survive checkpoint/upload retries; simultaneous identical attempts retain distinct IDs. Only the configured source name, engine and failure count are sent. Authentication observations cover that PostgreSQL instance, not a proven attempted database/customer. No PostgreSQL configuration, Docker port or mail service is changed. Current central `0.1.4-test` accepts the retained health/authentication contracts.

A real isolated PostgreSQL 17 producer generated the committed parser sample with the default English prefix. Native tests passed for actual Docker → parser → queue delivery, checkpoint-failure retry IDs, readiness refresh, inclusive timestamps and full-queue checkpoint preservation. The deliberately full queue test logs an expected persistence rejection. Linux source validation rejects incomplete/duplicate container scopes, other engines, file-plus-Docker sources and oversized capability keys. Existing Docker-mail readiness/replay and four Engine protocol/privacy/budget tests passed. Native Go formatting/vet/all tests, Linux cross-vet and Web build/lint/seven tests passed; backend Release build passed with zero warnings/errors. Full backend regression passed **222/222**, no failures/skips, in **9.42 minutes**, using a mail integration fixture containing the newly compiled Linux agent (`out/db-docker-backend-tests.log`).

The new adapter is not live on `.88` yet. After signed agent update, add the Docker fields to the existing `mail-db` entry while retaining its DSN environment and all existing mail settings. Activate Kella only and repeat the controlled monitoring-role failure after source activation. Confirm `database.auth_failed` centrally and in Recent activity before marking authentication delivery verified. Readiness alone is not proof of observed failures or detection/response. Default-prefix localized/other authentication messages are outside current coverage; interruption recovery depends on retained Docker logs. TLS remains off in the existing database.

### Docker authentication agent installed — 2026-12-08

Operator output on `.88` confirms the pinned `0.1.7-test` archive and trusted-key hashes, release signature and all payload hashes passed. The updater validated the current configuration and reported a successful update. The installed executable returns `0.1.7-test` and Kella is active. The exact locally tested archive SHA-256 is `41f62a76306a915f0b7527ed5c8c7bc505f831841e596380637733ed3000c3f3`. This verifies deployment/startup; the new Docker authentication source still requires activation on the existing `mail-db` entry and a fresh post-activation failure test. Existing database health delivery remains verified separately.

### Docker PostgreSQL authentication source activated — 2026-12-08

Operator output confirms candidate configuration validation, addition of the Docker authentication fields to the existing `mail-db` entry, and a successful Kella-only restart on `.88`. The source is `mail-db -> mp-postgres`, the agent is active, and the protected previous configuration is `/etc/kella/agent.yaml.before-db-auth.1796690352132839970`. This confirms source configuration/startup; a fresh post-activation controlled failure, central `database.auth_failed` persistence and Recent activity display remain pending. Existing DSN, mail settings and the database credential service environment are preserved by the staged edit.

### Live Docker authentication event received; collector degraded — 2026-12-08

After source activation the operator performed one expected monitoring-role authentication failure at `2026-12-08T00:41:54.572192+00:00`. The scoped central query returned `database.auth_failed` at `00:41:54.54215+00`, source `mail-db`, failures `1`. This verifies actual production parsing, queue/upload and central persistence for that attempt. However the same query reports capability `source.database_docker.mail-db=degraded` and a later health observation at `00:42:18.419079+00` reports database available but authentication source log-unavailable. Sustained authentication-source health and UI acceptance remain unresolved. Obtain the current-process collector warning before assigning a cause; do not treat the delivered event as proof of ongoing coverage.

### Previous complete regression — 2026-12-05

Local Release build passed with warnings as errors. The complete backend suite passed **222/222**, no failures/skips, in 15.93 minutes, including the new conflict/history/privacy regressions and existing real PostgreSQL, NATS, Postfix/Dovecot and native-agent flows. Log: `out/issue-review-full.log`.

Go formatting/vet/all native tests and the Linux amd64 build passed. The Linux Docker-mail readiness and replay test binary passed three tests, including the new real poll-to-facts readiness check. Web build/lint/7 unit tests passed. Chrome covered ambiguous message/health controls and missing Mail/Database setup, alongside existing approval, isolation, export, mobile and error-state flows. New screenshots are in `out/mail-security-browser/`.

The central host's agent update, live detection/response acceptance, Postfix queue/sending sources, sending-IP reputation setup, customer attribution, generic filter bridge and database health remain pending until the operator returns their results. The verified live scope now includes successful and failed Dovecot authentication collection, central persistence and dashboard display.
