# Generic mail filter integration (v1)

Kella monitors a filter and coordinates approved controls. The customer's mail system owns SMTP acceptance, SPF/DKIM/DMARC, reputation/DNSBL queries, content/URL/attachment analysis, Bayesian training, delivery and quarantine storage. Kella does not replace those engines or transfer message bodies/attachments to its cloud. No server IP or vendor is hard-coded.

Any filter can participate by implementing this HTTP contract directly or through a local bridge. Existing vendor APIs do not automatically implement it; the bridge must translate operations and enforce the same safety conditions.

## Agent configuration

```yaml
mailFilter:
  endpoint: http://127.0.0.1:8099
  adapter: primary-filter
  tokenEnv: KELLA_MAIL_FILTER_TOKEN
  allowControls: false
```

Provision a random bearer token of at least 16 characters in the named agent-service environment variable. Do not put it in YAML. Integration is disabled by default. Controls additionally require `allowControls: true` and `actions.dryRun: false`; infrastructure-only Kubernetes execution refuses them. Endpoint must use HTTPS or literal-loopback HTTP, without URL credentials/path/query/fragment. TLS verification stays enabled; redirects and environment proxies are disabled. Secure the local bridge against other local users.

All requests use `Authorization: Bearer <token>`, a 15-second timeout and 2 MiB response limit. Responses require HTTP 200, valid JSON, no extra fields/trailing documents. Errors never manufacture successful operations.

## Provider contract

`GET /v1/kella/status`:

```json
{"schema":1,"adapter":"primary-filter","status":"available","capabilities":["verdicts","quarantine","release","policy","urls","attachments","bayes"],"policyVersion":"p1","spamThreshold":5,"rejectThreshold":12}
```

Statuses: available/degraded/unavailable. Advertise only actual capabilities. Policy fields are meaningful with a version; thresholds are finite and `0 <= spam < reject <= 100`. These are adapter-defined scores, not universal spam guarantees. Agent removes release/policy capabilities when controls are disabled. Health older than five minutes is stale and prevents controls.

`GET /v1/kella/events?cursor=&limit=100`:

```json
{"schema":1,"nextCursor":"offset-1","events":[{"id":"event-1","ts":"2026-11-23T06:00:00Z","module":"mail","type":"mail.filter_verdict","severity":"warning","attrs":{"schema":"1","adapter":"primary-filter","messageId":"queue-123","recipient":"alice@example.test","sender":"sender@example.test","subject":"Account notification","direction":"incoming","verdict":"quarantined","category":"phishing","score":"9","reasons":"[{\"code\":\"suspicious_url\",\"score\":4,\"description\":\"Suspicious destination\"}]","revision":"r1","state":"held"}}]}
```

All attrs are strings. Identifiers (adapter/event/message/revision/policy/reason) match `[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}`. Recipient is one exact mailbox; sender one mailbox or empty. Subject is at most 200 characters; send empty text to omit sensitive subjects. No body/raw MIME/headers/URL lists/attachments. Reasons contain at most 20 objects with exactly code, finite score and description (maximum 160 characters, no controls). Scores are finite between -1000 and 1000. Unknown metadata keys are rejected.

Directions: incoming/outgoing. Verdicts: delivered/spam/quarantined/rejected. Categories: clean/spam/phishing/malware. States: none/held/released/deleted; held requires quarantined. Emit one record per recipient. Keep message identity stable, use a new immutable provider event ID and revision for each state change. Event time must be within the past 30 days, at most one minute future tolerance. Source IP is omitted/empty.

Pages have at most 100 events. Cursor is opaque printable text, at most 256 characters; nonempty pages must advance it. Empty page terminates polling. Keep a durable provider journal: replaying a cursor must return the same immutable events, not consume them destructively. Agent polls immediately and every minute, at most ten pages (1,000 events) per poll. This initial bounded rate needs capacity/backlog monitoring on high-volume systems.

The agent durably queues the complete page before atomically saving its cursor. Replay uses deterministic IDs and cloud deduplication. Disk-full/checkpoint failure does not advance the cursor. Existing queue capacity and retention limits apply. Invalid pages stop progress and generate unavailable health until repaired/replayed. Status/poll failures and recovery produce `mail.filter_health` observations.

`GET /v1/kella/messages/{messageId}?recipient=...` returns the current verdict attrs object for that exact message and recipient. Release requires unchanged revision and held state. Do not return content or message-wide quarantine authority.

`POST /v1/kella/commands`:

```json
{"schema":1,"id":"<action UUID>","kind":"release_filter_message","params":{"evidenceId":"<event UUID>","adapter":"primary-filter","messageId":"queue-123","recipient":"alice@example.test","revision":"r1"}}
```

Alternative `update_filter_policy` has exactly evidenceId, adapter, expectedVersion, spamThreshold and rejectThreshold in params; threshold values are invariant numeric strings. Headers are `Idempotency-Key: <action UUID>` and `If-Match: "r1"` (or policy version). Provider must authenticate/authorize, durably remember idempotency results, atomically compare the version and apply only the exact operation. Duplicate action IDs return the stored result without delivering twice. Release only the exact recipient, never a whole queue/multi-recipient message. Policy controls change only the two thresholds. Changed state/version returns conflict.

Successful acknowledgement: `{"schema":1,"commandId":"<same action UUID>","applied":true}`. Publish a new verdict revision after release and updated status/version after policy changes. Dashboard reflects observed provider state. A lost acknowledgement can leave a failed Kella action despite a provider-side change; reconcile its journal instead of blindly retrying release.

## Dashboard, authorization and alerts

`/mail/security` provides Overview, Messages, Quarantine and Filter settings; existing Mail Guard links there. Incoming events map by recipient, outgoing by sender against existing server mailbox/domain assets. Unknown ownership remains unmapped; provider cannot select customer IDs. Reads enforce organization/workspace/customer scope. Restricted users receive authorized evidence/reports without infrastructure-wide health or controls.

Read routes: `GET /api/mail-security`, `/api/mail-security/messages/{eventId}`, `/api/mail-security/report.csv`. List/export accept from/to/tenantId/serverId; list also offset/decision/held. Maximum range is 30 days; list deduplicates latest message/recipient observations in the selected window, paginates 100 rows, and marks sampling above 10,000 observations. Quarantine uses 30 days: synchronized metadata, not unlimited quarantine storage. CSV exports observation history including revisions, up to 10,000 rows; larger exports require a shorter range. Normal retention still applies. UTC hourly counts and verdict/category totals reflect the selected observation window.

Unrestricted Owner/Admin requests: `POST /api/mail-security/messages/{eventId}/release` and `/api/mail-security/filters/{healthEventId}/policy` with expectedVersion/spamThreshold/rejectThreshold. Both create pending approval actions. Existing approve/reject endpoints, signed expiring commands, durable replay protection, org action pause and audit apply. Filter approvals require Owner/Admin; release also requires destructive confirmation. Evidence/capabilities are rechecked before queueing, dispatch and provider execution. No automatic release/policy changes. Thresholds are filter-wide, not per customer.

`mail.filter_unavailable` incidents recover on available health. `mail.filter_volume` warns at 100 suspicious observations in ten minutes, scoped by organization/server/workspace/customer/adapter. State updates may contribute observations. Configure `Kella:Mail:FilterVolumeThreshold` (clamped 10–10,000). Both rules use existing alert routes; no third-party analysis service is called. Operational reports recognize filter health/incidents; dedicated CSV provides message decisions.

## Validation, conflicting revisions and history

String limits use UTF-16 code units consistently with ingestion: subject 200, reason description 160 and each raw attribute value 4,096. Supplementary characters such as emoji count as two units. Enum values and attribute names must match one complete allowed value; combined values and hexadecimal floating-point text are rejected before any page enters the upload queue. A rejected page retains its cursor for repair/replay; it is not silently discarded. Previously queued invalid data requires separate inspection; this fix does not delete a queue.

Revisions and event UUIDs are opaque identities, not sequence numbers. Conflicting facts at the same latest timestamp are unresolved: the API marks `ambiguous`, statistics place the message under `unresolved`, and the UI shows review-required state. Quarantine also includes unresolved observations for review without authorizing release. Conflicting health disables policy/release controls. Controls fail closed when their bounded evidence window overflows. Providers must publish an unambiguous, later observation to resolve a conflict; preserve at least PostgreSQL's microsecond timestamp precision. No revision is inferred from UUID order.

Message action history follows the exact server/adapter/message/recipient identity across retained revisions. Each action's original evidence must still be visible within the reader's organization, workspace and customer scope. Moving ownership does not expose the earlier customer's action history to the new customer. The existing 1,000-action query budget and event retention still apply.

## Verification boundary

`MailFilterTests` cover contract/rules, enrollment/ingest, deduplication, privacy rejection, org/customer isolation, CSV, permission/approval and signed commands. `MailFilterNativeAgentTests` compiles a real Go agent and runs a loopback contract provider with Kella HTTP: ingest → request → approval → signed command → exact version-pinned operation → acknowledgement → observed release and policy update. Go tests cover provider auth, bounds, redirects, strict metadata, versions, idempotency headers and cursor replay/checkpoint failure.

These local tests use a fixture provider. A production vendor bridge still needs vendor-specific implementation and real mail/quarantine routing verification. This feature does not install an independent spam engine, Rspamd, DNSBL subscriptions or antivirus signatures.

For browser checks, build the web application and run `node web/tests/mail-security.browser.mjs` from the repository root (set `CHROME_PATH` if Chrome is installed elsewhere). It checks overview, quarantine/detail, explicit release confirmation, policy rejection, pagination, customer-scoped export/navigation, Viewer restrictions, API error rendering and narrow-screen overflow. Screenshots are saved under `out/mail-security-browser/` using fixture data only.
