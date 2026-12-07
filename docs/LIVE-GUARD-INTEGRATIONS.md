# Risk Map, Docker mail logs, Meghly Voice and Gemini

Implemented locally on 2026-12-02. These changes require updated central images and a newly signed agent release. They have not been deployed to the operator's hosts by this change.

## Risk Map

Large loaded neighborhoods previously drew every IP label and relationship on the same radial canvas. The UI now draws a budget of 36 individual nodes plus groups for omitted node types. Focus, selection and a bounded selection of highlighted nodes remain individually visible. Each group retains the actual members, searchable with 25-member pages; opening a member changes the map focus. Selected relationships paginate in batches of 50. IP labels appear on selection, keyboard focus or hover rather than all at once.

Collapsed links aggregate counts by projected endpoints and relationship type. A group link does not establish that every member has every displayed relationship: inspect the actual member for that evidence. Group-internal links are omitted from the drawing; stored graph data is unchanged. Existing type/risk/time filters and backend query limits still apply. This fixes presentation, not risk-score calculation or missing public-IP/listener evidence.

## Linux Docker mail source

Process discovery establishes a Guard candidate, not working telemetry. A host agent cannot automatically read a container's stderr through the host's ordinary `/var/log/mail.log`. Enable exact sources only where the operator has verified the container's active logging path.

Example additions to an existing Linux host agent configuration:

```yaml
logs:
  auth: auto
  mail: /var/lib/docker/volumes/mailplatform-maillogs/_data/mail.log
mailDocker:
  socket: /var/run/docker.sock
  sources:
    - name: mp-dovecot
      service: dovecot
```

The names/path above describe the operator's observed mail deployment, not built-in customer assumptions. Other installations select their own exact names and paths. Preserve enrollment credentials and all existing settings when editing. Select `service: postfix` only if that container actually emits supported Postfix records to Docker logs. Avoid reading the same stream through both file and Docker sources, which would count observations twice.

Collection polls every 15 seconds, using GET-only inspect and logs requests over the local Unix socket. It handles TTY and Docker multiplexed framing, normalizes direct Dovecot login prefixes, and sends only existing recognized mail events. Raw logs stay local. It neither restarts mail containers nor changes SMTP, Dovecot, Rspamd or mail routing. The Docker socket grants powerful access at the OS level; this collector's GET-only behavior is not a socket-level permission boundary. A restricted compatible local socket proxy can enforce the inspect/log read boundary. No Docker TCP listener is required.

Up to eight sources are allowed. Each read covers at most one minute, 2 MiB and 64 KiB per line. Oversized/malformed/unordered windows fail without advancing the checkpoint. Persistent per-source checkpoints advance after events enter the local disk queue. Stable container/timestamp/occurrence-derived IDs support deduplication on replay; identical records at one timestamp retain distinct occurrences. Parser correlation is staged for failed-checkpoint retries but remains memory-only across a process restart, as in the file parser.

First activation starts near the current time, not from historical logs. Recovery requires the relevant container and its Docker log history to remain available; removed/rotated history cannot be recovered. Container recreation changes identity. An enabled source means it can be read, not that mail events have occurred or all mail defenses are operational. Servers shows per-source health; oversized/unreadable sources are degraded.

The `0.1.5-test` agent fixes the Docker log request's time parameters: the Engine API expects Unix seconds with an optional nanosecond fraction; CLI-style RFC3339 dates must be converted before sending. The fixed collector retains nanoseconds and reports safe HTTP failure codes without daemon bodies or transport details. Existing disk checkpoints and queued event IDs remain compatible. Do not reset a checkpoint when applying this update: retained Docker logs are replayed from the saved position. The tagged `kella_docker_mail_native` Linux collector test reads a deliberately provisioned `kella-mail-timestamp-*` fixture through the real Engine; its required fixture name comes from `KELLA_DOCKER_MAIL_FIXTURE`. [Docker client conversion](https://github.com/moby/moby/blob/v28.5.2/client/container_logs.go) and [daemon timestamp parser](https://github.com/moby/moby/blob/v28.5.2/api/types/time/timestamp.go).

The `0.1.6-test` parser also recognizes `imap-login: Info: Login:` and the corresponding explicit authentication failures in direct Dovecot logs, retaining the existing syslog forms and POP3/submission contracts. The `Info:` marker is accepted only in the authentication prefix; raw log text and session identifiers are not added to events. `agent/fixtures/mail/dovecot-docker-info.py` produces actual Dovecot 2.3.19.1 login/failure records inside a network-disabled fixture; the sanitized capture is `agent/internal/parsers/testdata/dovecot-docker.log`. The tagged native agent test reads those Docker records, persists both event types and verifies gzip upload, failure retry and stable IDs against a loopback test receiver. Its receiver is a test adapter, not the operator's live central API. Keep production checkpoints intact when updating. Previously unrecognized records that the source already passed are not automatically reimported by this parser update; verify a new login after installation.

On the observed `.88` server, the shared `mail.log` was empty and Dovecot had recent stderr records. Postfix and logrelay had no records during the short observation window, which alone does not prove a logging failure. Confirm a new real mail event and its active source separately. Mail Guard authentication/send detections need matching normalized events; spam scores, verdict statistics and quarantine controls additionally need the existing generic mail-filter v1 bridge. Docker auth logs do not manufacture those filter results. Container-specific remediation remains subject to existing executor capability and approval checks.

Readiness changes now request a coalesced facts refresh within one minute. The six-hour process/configuration discovery interval remains for unchanged sources. Failed facts uploads are retried through the same one-minute refresh rather than leaving the UI stale for six hours.

## Meghly Voice critical calls

The adapter implements the actual provider contract inspected in the local MeghlyVoice source (`CallContracts.cs`, `VoiceApi.cs`, `ApiAuthentication.cs`):

```http
POST /v1/calls
Authorization: Bearer <tenant API key with calls:write>
Content-Type: application/json
```

Body fields: `agentId`, `to`, `variables`, `idempotencyKey`. The published outbound agent must declare `incident_number`, `severity` and `alert_message` variables and speak `alert_message` in its skill. Kella sends a fixed incident number/severity/dashboard instruction, not raw evidence, message content or AI-generated incident text.

Set these in the protected provider environment used by both API and Worker:

```dotenv
Kella__Voice__Provider=meghly
Kella__Voice__Meghly__BaseUrl=https://your-voice-api.example
Kella__Voice__Meghly__ApiKey=<tenant-scoped provider key>
Kella__Voice__Meghly__AgentId=<published outbound agent UUID>
Kella__Voice__Meghly__OrganizationId=<authorized Kella organization UUID>
```

`OrganizationId` is the Kella organization, not the provider tenant ID. Calls refuse other organizations. This deployment-level adapter serves one configured organization; it is not a multi-organization credential store. HTTPS is required. Unknown provider names fail configuration rather than falling through to another billing provider. Unset provider preserves existing Twilio behavior.

In Alerts, set the on-call user's E.164 phone and enable Voice on the Critical route. Existing default routes are unchanged. Real incident calls require a persisted delivery ID and Critical/Down severity; the explicit channel test can make a test call. Provider agent publication, outbound line, balance, allowed hours, DNC and frequency controls still apply. No such controls are bypassed.

The persisted delivery identity becomes a stable provider idempotency key. Kella records the accepted call ID; accepted is not proof that a person answered. Invalid acknowledgements use the existing uncertain outcome rather than blindly placing another call; explicit refusals fail. Twilio callback/DTMF approval routes are not Meghly callback routes. This adapter does not add Meghly answer tracking or phone-based remediation approval. Calls remain independent of AI latency/failure.

## Gemini summaries

Gemini was already a supported asynchronous incident-analysis provider, with default `gemini-3.1-flash-lite`. The settings response now reports whether credential encryption is ready; the UI explains missing configuration and free-tier limits. Configure one stable 32-byte Base64 `Kella__Ai__KeyEncryptionKey` shared by API and Worker before storing a provider key. Keep it private and persistent; replacing it makes existing encrypted credentials unreadable. Enter the Gemini API key privately in AI settings, select Gemini, keep a currently supported model and enable analysis.

Free-tier availability and quotas depend on the Google project/model; free does not mean unlimited. Free-tier input may be used by Google to improve products. Check [Google pricing/data use](https://ai.google.dev/gemini-api/docs/pricing) and [project limits](https://ai.google.dev/gemini-api/docs/rate-limits). Kella's existing redactor excludes raw logs/mail and strips sensitive identifiers before the background AI job. Hosted inference is still external data processing. The deterministic detection/action path does not depend on AI.

## Deployment boundary

Build updated API, Worker and Web images from the current local code. Build and sign an updated Linux agent bundle for each protected host; the old `0.1.3-test` bundle does not include this collector or the package-probe timeout fix. Preserve each existing agent configuration/token/state and verify the signed release before update. Configure the source after installing the compatible agent. Preserve central secrets, database volumes and the server's existing Data Protection bind mount at `/opt/kella/state/api-data-protection`; replacing the Compose file must not discard that server-specific mount.

Only local automated fixtures are exercised here. Actual mail delivery, source configuration, provider credentials, call acceptance/answering, Gemini inference and post-deployment resource use require separate live verification. Do not label those checks passed from this code change.
