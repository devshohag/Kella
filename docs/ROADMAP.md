# Kella — Functional implementation roadmap

Approved scope: 2026-11-09. **10 phases, 80 commandable steps.** This roadmap is part of [SPEC.md](SPEC.md), the source of truth. Preserve existing working code; complete and verify missing behavior instead of rebuilding each feature.

## How to request work

Send `Step 1.1 করো`, then `Step 1.2 করো`, and so on. A step ID always refers to this document, not the historical v0.1 phase numbers. Implement only the requested step unless the user explicitly authorizes more. A step can require several vertical slices or commits; it is not a promise of one commit or a time estimate.

Execute phases in numeric order and steps in listed order. Shared infrastructure can be built before its consumers, but do not implement later-phase features early. If existing code already satisfies part of a step, retain it and verify the remaining requirements.

### Completion rules

- `[ ]` = coding completion has not been verified against this roadmap. Existing partial implementations are not reset or discarded.
- `[x]` = implementation, applicable migrations, API/agent contracts, necessary UI/configuration, meaningful automated tests and documentation for the step are complete. Record evidence below that step before ticking it.
- Every parser uses sanitized real-log fixtures. Every new authorization boundary and privileged action gets tests. Infrastructure changes use actions, commands and audit records; integrations use equivalent tracked execution records.
- External services use test adapters/fixtures where appropriate. Do not claim a real integration was verified merely because a mock passed. If a required format or platform detail is unknown, record it in `decisions/OPEN_QUESTIONS.md`; do not substitute a fake success or placeholder for the requested functionality.
- Run the repository checks from `CLAUDE.md` before each commit. Integration checks must exercise relevant success, rejection and recovery behavior. Document platform limitations explicitly.
- A phase's **coding gate** passes when all eight steps are checked and its automated integration scenarios pass. Real customer/server installation is not a prerequisite for proceeding to the next coding phase.
- The user will perform real-server, mail-server and call-center testing after the coding workflow is complete and report bugs. Record that separately under "Real-system verification". Passing a coding gate does not mean production validation or feature parity with another security product.
- Do not launch deployments, buy services, send real alerts or perform actions against the user's infrastructure merely because a roadmap step describes them; the specific step/request must authorize those operations.

## Scope boundaries

Included: shared organization-isolated panel; manual organization/owner provisioning; optional customer/workspace ownership; Linux and Windows agents; Server, Mail, Web, Voice, basic Database, Docker and Kubernetes functionality; incident operations, notifications, AI and reporting; installable deployments. A central Kella deployment may share a machine with another app, with separate ports, data and credentials. Monitored infrastructure runs the appropriate agent/operator.

The five review additions are file integrity monitoring, malware-scanner integration, vulnerability scanning, runtime detection integration and threat-intelligence enrichment. They are planned work, not already implemented features. Prefer maintained engines/adapters over inventing antivirus/scanner engines. Evaluate licenses, supported versions, permissions, failure modes and resource budgets when selecting an adapter; the examples ClamAV, Trivy and Falco do not require running all of them everywhere.

Excluded: pricing, packages, billing, payment, subscriptions/trials, sales/CRM, commercial self-service onboarding, market-specific consoles, reseller/white-label portals, advanced enterprise SSO/SCIM, residency/compliance certification, a proprietary full EDR/antivirus/ransomware-recovery engine, global DDoS scrubbing, full SASE/Zero Trust access gateway, full SIEM replacement and managed SOC service. Deployment markers and capacity forecasting are deferred. Basic authorization, isolation, audit and operational backup/restore are included.

## Existing baseline (reuse; not new step-completion claims)

The repository already contains auth/TOTP and organization filters; Linux enrollment, facts, heartbeats and parsers; disk event queue; NATS transport and retry identity; tenant/asset attribution; SSH and selected mail rules; IP block/unblock and sender hold/release; incidents, role enforcement, Telegram workflows, baselines, reputation monitoring and data-backed dashboard screens. These implementations still need checking against the expanded acceptance criteria below. Current activity pages do not establish that their collectors or response engines are complete.

## Phase 1 — Core access and security engine (8 steps)

- [x] **1.1 — Organization ও owner provisioning.** Add an audited administrative CLI or equivalent restricted tool to create, list and disable isolated organizations, initialize an owner and manage basic configuration. Prove two organizations can use the same deployment without sharing data. No public signup or billing.
  Evidence (2026-11-13): Local org-admin create/list/configure/disable, nullable DisabledAt migration and access checks. OrganizationAdminTests provisions two owners, verifies cross-organization read/write isolation, checks audit records and confirms disable blocks existing dashboard and agent credentials. Backend 84/84, Linux Go checks and web build/lint passed.

- [x] **1.2 — Customer/workspace ও asset ownership.** Make external customer ownership optional, add optional operational workspace grouping and support direct organization-owned assets. Migrate existing tenants/servers without changing IDs or breaking routes. Validate all ownership references and provide the basic mapping UI; test cross-scope attribution and reads/writes.
  Evidence (2026-11-13): PostgreSQL upgrade preserves existing asset, tenant and server IDs. OwnershipPostgresTests verifies direct ownership, scoped mapping writes, legacy route compatibility and the database foreign key. AgentApiTests verifies workspace attribution in stored events. Backend 85/85, Linux Go checks and web build/lint passed.

- [x] **1.3 — Permissions ও session security.** Complete server-side role/permission checks for existing and new routes, optional workspace/customer restrictions, session/refresh revocation, CSRF protection and public-endpoint rate limits. Define and implement a tested PostgreSQL RLS/app-role isolation strategy, including explicit scoped worker execution. Add an audit viewer; no enterprise identity federation.
  Viewer restriction evidence (2026-11-13): Owner/Admin can assign one workspace, one customer, or both via `PUT /api/users/{id}/viewer-scope`. Two null values restore organization-wide Viewer access. PostgreSQL composite foreign keys enforce same-organization assignments. Restricted sessions can read matching incident summaries and asset rows. Organization-wide reads and mutations fail closed. Incident details omit evidence and actions for restricted users. Scope changes apply on the next authenticated request. Backend 87/87, Linux Go checks, and web build/lint passed.

  Worker scope evidence (2026-11-13): Scheduled baseline and IP reputation jobs enumerate active organizations and use a separate scoped context for each. Baseline aggregation SQL filters by organization explicitly. Incident numbering and release acknowledgement use scoped EF queries. PostgreSQL regression coverage verifies that another organization's event does not contribute to the requested baseline. Backend 87/87, Linux Go checks, and web build/lint passed.

  Database isolation: the organization policy migration covers sessions, assets, workspaces, tenants, events, findings, incidents, actions, commands, baselines, reputation, alert data and audit entries. Apply migrations and provision the initial organization with the owner connection before starting API and worker. Create a separate `kella_runtime` group and grant it to a non-owner login without superuser or RLS bypass privileges. Apply `deploy/postgres-runtime-grants.sql`, point both runtime processes at that login, and set `Kella__Database__UseRestrictedRole=true` and `Kella__DevOrg__Enabled=false`. The runtime API skips migration and seeding in this mode. Organization scope is set on every connection checkout and requires Npgsql connection reset.

  PostgreSQL verification: a non-owner role with a one-connection pool sees only the selected organization's workspaces, rejects a cross-organization insert, and sees no rows without a scope. Backend 88/88, Linux Go checks, and web build/lint passed.

  Credential isolation: users, servers and enrollment keys are also covered by RLS. Login, Telegram, agent authentication and enrollment resolve the organization through narrowly granted PostgreSQL functions that return only its ID. Ambiguous Telegram chat IDs and agent hashes are rejected. Reapply the runtime grants script after migrating to grant execution on the new functions. Restricted-role API integration passed for login, server listing, agent enrollment and authenticated command polling. Backend 88/88, Linux Go checks, and web build/lint passed.

  Coding gate evidence: restricted-role PostgreSQL integration verifies the server-health worker opens a scoped incident, a registered Responder can acknowledge it through an authenticated Telegram webhook, and a replay creates no second update. Enrollment polling requires the same Responder permission as key creation. Health and hold-expiry jobs skip disabled organizations. Backend 88/88, Linux Go checks, and web build/lint passed.
  Session evidence (2026-11-13): Database-backed sessions, one-time refresh rotation, logout revocation, current-role validation, browser mutation CSRF checks, configurable public rate limits, and an Owner/Admin audit viewer. Existing cookies require a fresh login after the session migration. Rate limits use the connection address and are shared by traffic arriving from the same reverse proxy until trusted forwarding is configured. Backend 86/86, including PostgreSQL migration and access tests. Web build and lint passed.
- [x] **1.4 — Versioned event contract ও persistence.** Extend the compatible agent contract with schema/platform/receipt metadata, validate counts, decompressed size, timestamps, event types and attributes, and derive ownership from credentials. Persist accepted events before detection with durable handoff/retry identity; test partial batches, duplicate uploads and crashes between persistence and publication.
  Evidence (2026-11-13): Schema v1 and optional platform metadata, validated batches, and atomic event/receipt persistence before publication. PostgreSQL integration verifies a pending receipt survives without a publisher and is later published. Agent tests cover invalid mixed batches and stable identity when a retry changes the timestamp. A fresh API host publishes the pending PostgreSQL receipt left by the previous host. Oversized decompressed gzip returns HTTP 413. Backend 89/89, Linux Go checks, and web build/lint passed.
- [x] **1.5 — Signal aggregation ও baselines.** Provide reusable, organization-scoped windows and hourly baselines for later Guards, with deterministic late/out-of-order handling, cold-start thresholds, bounded state and restart recovery. Preserve existing rule/event names and test replay outcomes.
  Evidence (2026-11-13): Bounded event-time windows with late-hit handling and organization scope. Mail windows also key on workspace and customer. Baseline cache updates follow successful database saves. Startup replays up to 50,000 processed events per active organization from the last two hours without persisting findings or actions. Late-window, eviction and cross-organization tests pass. Backend 92/92, Linux Go checks, and web build/lint passed. Restricted-role PostgreSQL integration replays 19 processed SSH failures without emitting findings or commands. The next live failure produces exactly one finding and command using the restored window.
- [x] **1.6 — Durable processing ও failure recovery.** Complete NATS consumer acknowledgement, backpressure, retries, poison-message/dead-letter handling, authorized replay tooling and processing-lag visibility. Cover process/broker/database failures and duplicate delivery without repeated unintended actions. Keep the non-durable in-memory bus explicitly local-only.
  Evidence (2026-11-13): JetStream stores malformed payloads in a bounded file-backed dead-letter stream before acknowledging the original delivery. The worker reconnects after subscription failures. Broker restart test verifies duplicate publish suppression and continued valid delivery after a malformed message. Backend 92/92, Linux Go checks, and web build/lint passed. Owner/Admin processing lag is visible on the audit page. Audited POST /api/processing/{id}/replay requeues a published, unprocessed receipt after ten minutes. PostgreSQL tests verify lag and Viewer denial. PostgreSQL integration blocks the processed receipt update after a finding and action commit, then verifies recovery produces no duplicate finding or action. Delivery findings have a stable event/rule identity. Restricted-role PostgreSQL and JetStream integration verifies Owner replay, Viewer and cross-organization denial, a single audit record and rejection after processing. The integration also stops the worker after finding and action commit while the receipt update is blocked. The replacement worker receives the pending JetStream delivery, completes its receipt and leaves one finding and action for that event. The test uses a five-second acknowledgement wait, while the default is five minutes.
- [ ] **1.7 — Agent credentials ও command security.** Implement credential rotation/revocation and a compatible, versioned signed envelope covering target identity, action ID, nonce and expiry. Persist execution identities/results across restart, reject replay/wrong-target/expired/unknown commands and retry acknowledgements safely. Test migration from the current protocol; do not silently accept weaker commands.
- [ ] **1.8 — Configurable rules, playbooks ও action lifecycle.** Apply per-org/scope rule overrides and playbooks through a shared engine. Implement action idempotency, risk tiers, preconditions, approve/reject/expire/revert APIs, emergency pause, allowlists and action/blast-radius limits. New scopes default to alert-only; every privileged mutation is audited. Expose basic policy controls and test the complete event-to-action path.

**Coding gate:** Automated event → persisted evidence → rule → incident → policy → approved/automatic command → result/rollback scenarios pass, including isolation and replay rejection. Later Guards may add new rules and registered actions through these contracts.

## Phase 2 — Linux Server Guard (8 steps)

- [ ] **2.1 — Validated capabilities ও diagnostics.** Extend Linux discovery to verify service version/configuration, readable sources, permissions and supported executors. Report available/enabled/needs-configuration/unsupported/permission-denied/degraded accurately, and implement allowlisted read-only `run_check` diagnostics.
- [ ] **2.2 — Host metrics ও history.** Implement sampling/averaging and cloud metrics proxy/storage for CPU, memory, disk, load and uptime. Complete deterministic sustained-high rules, configurable thresholds, recovery and charts. Test collection and metrics authorization.
- [ ] **2.3 — Service ও package monitoring.** Add systemd/journald or supported file collectors for service transitions and update/security-update counts. Emit stable event names, debounce short transitions and create/recover service incidents with fixture-driven tests.
- [ ] **2.4 — SSH protection ও firewall controls.** Finish authentication collection across supported Linux layouts, rule overrides, block/unblock TTL and maximum-block limits. Merge file/org/control-plane allowlists, persist required state and expose action results. Cover IPv4/IPv6, failed nftables operations, rotation and recovery in automated tests.
- [ ] **2.5 — Server offline/recovery workflow.** Complete heartbeat-based online/degraded/offline transitions, outage deduplication, recovery evidence and notification triggers. Ensure other event types cannot incorrectly conceal a missing required heartbeat; test timing with controlled clocks.
- [ ] **2.6 — File integrity monitoring.** Watch configured files/directories for creation, modification, deletion and relevant permission changes. Use scoped baselines, exclusions and bounded queues; report evidence without uploading sensitive file contents. Configure monitoring and display changes; test legitimate updates and suspicious changes.
- [ ] **2.7 — Threat-intelligence enrichment.** Add a pluggable IP/domain/hash reputation adapter with source, timestamp, confidence and expiry, scoped caches, quotas and failure handling. Enrich incidents asynchronously; unavailable or clean feeds must not prove safety or independently justify disruptive actions. Test using deterministic feed fixtures.
- [ ] **2.8 — Server detail ও end-to-end view.** Complete live setup status, capability health, metric history, findings, file changes, diagnostics, action controls and audit links. Measure the base agent resource budget in a documented automated workload; show auxiliary scanners separately. Verify server scenarios with controlled integration environments.

**Coding gate:** Supported Linux fixtures and controlled integration scenarios connect collectors to rules, server status, commands and dashboard evidence. Actual user-server acceptance remains separately pending.

## Phase 3 — Mail Guard (8 steps)

- [ ] **3.1 — Mail discovery ও configuration.** Validate supported Postfix/Dovecot versions, log locations, authentication identity and sending-IP facts. Show setup requirements and map mailbox/domain ownership without assuming every detected mail process is supported.
- [ ] **3.2 — Authentication ও queue collectors.** Complete real-log parsers, queue-ID correlation, normalized authenticated sender identity, message counts and active/deferred queue sampling. Handle rotation/truncation and avoid uploading message bodies or raw logs.
- [ ] **3.3 — Brute-force ও country-login rules.** Implement/tune IP and mailbox brute force and new-country login with a pluggable geolocation source, history, explicit unknown-country handling and shared-IP false-positive fixtures. Use the stable rule codes and thresholds in SPEC §9.
- [ ] **3.4 — Outbound spike ও takeover correlation.** Complete per-mailbox baselines and the specified prior-brute-force/new-country plus outbound-spike correlation. Replace simplified shortcuts where necessary; test legitimate bulk mail, unauthenticated forwarding, restart recovery and separate customers on one server.
- [ ] **3.5 — Queue growth ও sending-IP reputation.** Implement queue size/growth rules and explicit outbound-IP DNSBL/reputation checks. Report source/errors accurately, deduplicate listing incidents and handle delisting. Show queue/reputation history and supported configuration.
- [ ] **3.6 — Sender hold/release ও rollback.** Finish supported Postfix access-map validation, atomic changes, expiry, idempotency, structured failure reporting and safe sender-specific release. Test configuration reload failures, concurrent commands and partial recovery; preserve unaffected senders.
- [ ] **3.7 — Mailbox privileged actions.** Define and implement a credential-backend adapter for password reset/session revocation and an approval-controlled held-message purge. Target exact mailbox/queue scope, protect secrets and require explicit destructive approval. Ship a documented supported adapter, including negative tests; unsupported backends must fail explicitly.
- [ ] **3.8 — Mail dashboard ও incident workflow.** Complete mailbox/customer context, login/queue/sending history, rule controls, reputation evidence, pending approvals, hold/release results and report inputs. Verify mail event → detection → action → incident timeline using automated Postfix/Dovecot integration fixtures.

**Coding gate:** The documented supported mail configuration completes benign and abuse scenarios without cross-customer attribution or unintended sender actions. User mail-server testing is recorded later.

## Phase 4 — Web Guard (8 steps)

- [ ] **4.1 — Site discovery ও mapping.** Validate supported Nginx/Apache configurations, access-log formats and site/server/customer identity. Report permissions and unsupported layouts; provide per-site setup controls.
- [ ] **4.2 — Request rollups.** Implement bounded one-minute summaries for traffic, errors, networks/countries, paths and configured client signals. Use real sanitized logs, handle rotation and collect no raw request bodies or sensitive query strings.
- [ ] **4.3 — Traffic baselines ও spike rules.** Build site/hour baselines, fixed cold-start behavior, configurable spike thresholds and recovery. Test campaigns, periodic traffic and unusual request patterns.
- [ ] **4.4 — Deterministic classifier.** Implement SPEC §10 evidence and score calculation with explicit missing-data/uncertainty handling. Correlate relevant mail campaign evidence only within authorized scope; uncertain classification requests human review.
- [ ] **4.5 — Configured WAF response.** Implement scoped Cloudflare credentials, verification, challenge/rate-limit actions, expiry, response status and rollback. Mutations require configured policy and action/audit records. Cover provider errors and retries with contract fixtures; do not claim a proprietary WAF or DDoS network.
- [ ] **4.6 — Site resource containment.** Implement `cap_site_cpu` only for validated site-specific service layouts, with current-limit checks, preconditions, approval policy and restore path. Unsupported shared pools must not be throttled as though they were isolated sites.
- [ ] **4.7 — Malware scanner integration.** Add a maintained scanner adapter for scoped site/file scans, signature-update health, scan scheduling and structured findings. Implement approval-controlled quarantine and restore where supported, with exclusions and resource limits. Use safe test files/fixtures and never auto-upload customer files to external services.
- [ ] **4.8 — Web dashboard ও full flow.** Show per-site traffic, classification evidence, scan findings, affected assets and action/rollback results. Verify benign spikes, attack fixtures and scanner failure states end to end; make unavailable integrations visible.

**Coding gate:** Web collection, classification, configured response and malware-scan findings are connected to shared incidents and UI. Real-site configuration tests remain separate.

## Phase 5 — Voice / call-center Guard (8 steps)

- [ ] **5.1 — PBX capabilities ও trunk ownership.** Define supported Asterisk/FreeSWITCH adapters and configuration contracts; identify readable event sources, versions, permissions and trunk/customer mappings. Unsupported PBX variants must be labelled accurately, including Kamailio until an adapter is implemented.
- [ ] **5.2 — SIP authentication collection.** Parse supported SIP authentication failures/successes and client identity from sanitized real fixtures. Normalize timestamps and handle log rotation without exposing credentials or collecting call audio.
- [ ] **5.3 — Call events ও trunk metrics.** Collect call start/end, direction, destination, concurrency and outcome through supported PBX interfaces; deduplicate repeated events and attribute trunks. Add stable contracts for missing end/outcome events without renaming existing types.
- [ ] **5.4 — SIP brute-force protection.** Implement configurable per-source/trunk detection, trusted carrier/management exceptions and shared block/unblock actions. Test NAT/shared networks and cross-trunk impact.
- [ ] **5.5 — Toll-fraud detection.** Add trunk/time baselines, configurable destination/prefix policy, volume/rate signals and correlation evidence. Test legitimate international campaigns and unknown baselines; policy must not treat every international call as fraud.
- [ ] **5.6 — Approved trunk response.** Implement a documented PBX adapter to restrict/restore outbound traffic for an exact trunk. Require approval by default, verify current state and permissions, retain rollback state and audit results. Do not terminate unrelated calls or rewrite global dialplans.
- [ ] **5.7 — Voice incident context.** Connect SIP/call findings to incident timelines, severity, affected customer/trunk and shared-infrastructure impact. Deduplicate repeated signals and show incomplete evidence rather than inventing call costs or losses.
- [ ] **5.8 — Call-center dashboard ও integration flow.** Implement trunk status, call activity, destination evidence, approvals and response results. Run controlled PBX scenarios through collectors, rules, shared actions and report inputs; document the supported interface and configuration.

**Coding gate:** Supported PBX adapters and fixture/integration scenarios complete the SIP/toll-fraud workflow. The user later verifies their actual call-center configuration.

## Phase 6 — Windows agent (8 steps)

- [ ] **6.1 — Platform separation.** Split Go collectors, service management and executors into explicit Linux/Windows implementations with shared versioned protocol/queue code. Keep Linux behavior working and publish the supported Windows-version matrix.
- [ ] **6.2 — Windows service ও installer.** Add service installation/start/stop/uninstall, protected config/credential storage and documented permissions. Test service restart and failure recovery without requiring a Linux shell.
- [ ] **6.3 — Host ও service telemetry.** Implement Windows CPU/memory/disk/uptime and service health collection, capability reporting and normalized events, reusing shared host rules where semantics match.
- [ ] **6.4 — Windows Event Log collection.** Add bounded, checkpointed readers for documented authentication, account/privilege and selected system/security events. Handle restart, unavailable channels and permissions with replayable fixtures.
- [ ] **6.5 — Selected Windows detection rules.** Implement documented suspicious authentication/account/service/process signals supported by the collected evidence. Test benign administration and missing audit settings; do not claim kernel-level EDR visibility.
- [ ] **6.6 — File monitoring ও scanner adapter.** Implement Windows file-change monitoring and a supported malware-scanner adapter using the shared findings contract. Test resource limits, inaccessible paths and controlled quarantine/restore behavior; no proprietary antivirus engine.
- [ ] **6.7 — Windows response execution.** Implement explicitly allowlisted supported actions, such as scoped temporary firewall blocks or approved service actions, with command replay protection, preconditions and rollback. Use Windows-native APIs/arguments; no arbitrary remote PowerShell/shell execution.
- [ ] **6.8 — Windows dashboard ও compatibility tests.** Connect capabilities, events, incidents, scan findings and results to the shared panel. Test supported Windows service/protocol/update behavior and Linux compatibility in CI/controlled environments; record what still requires user Windows-host verification.

**Coding gate:** The supported Windows agent installs and completes its documented collector/rule/action workflows in automated platform tests; feature coverage is stated explicitly.

## Phase 7 — Database, Docker and Kubernetes (8 steps)

- [ ] **7.1 — Basic Database Guard.** Implement documented PostgreSQL/MySQL health/authentication and exposure/configuration collectors with least-privileged credentials, normalized findings and database/asset mapping. Show unsupported checks explicitly; no query content/body ingestion or full database firewall.
- [ ] **7.2 — Docker inventory ও lifecycle.** Collect container/image inventory, health, restarts, resources, exposed ports and lifecycle events. Document Docker socket permissions, isolate access and test a reduced-permission mode where feasible.
- [ ] **7.3 — Vulnerability scanning integration.** Add a maintained image/package scanner adapter with scoped schedules, database-update health, findings deduplication, affected versions/fix data and resource budgets. Test scanner failure, stale data and repeated results; do not execute arbitrary images to scan them.
- [ ] **7.4 — Kubernetes operator ও identity.** Implement cluster enrollment, per-cluster scoped credentials, namespace selection, least-privileged RBAC and deploy/uninstall manifests. Reuse compatible cloud contracts with explicit cluster/node identity and rotation.
- [ ] **7.5 — Cluster/workload inventory ও health.** Collect authorized namespaces, nodes, workloads, pods, events and resource/health information. Preserve ownership relationships, handle watch reconnection and prevent cross-cluster/namespace access.
- [ ] **7.6 — Configuration ও exposure findings.** Implement Kubernetes/Docker misconfiguration adapters/rules, including scoped privilege, exposure and workload-policy findings. Show exact evidence, exclusions and remediation guidance; integrate vulnerability context without overstating exploitability.
- [ ] **7.7 — Runtime threat integration.** Integrate a maintained host/container/Kubernetes runtime detector through an authenticated local/operator adapter. Normalize process/syscall-derived findings, preserve source/rule identity, document kernel/driver permissions and handle dropped/degraded sources. This is detection integration, not a proprietary exploit-prevention engine.
- [ ] **7.8 — Infrastructure response ও dashboard.** Implement explicit approved container/workload actions with target validation, current-state checks, audit and a defined recovery path where possible. Display DB/container/cluster inventory, risks, scans and results; test namespace isolation and deny broad/destructive default actions.

**Coding gate:** Documented DB/Docker adapters and a controlled Kubernetes cluster exercise inventory, vulnerability/config/runtime findings and approved scoped actions end to end.

## Phase 8 — Incidents and notifications (8 steps)

- [ ] **8.1 — Incident lifecycle ও assignment.** Complete shared correlation, acknowledgements, responder assignment, contain/resolve/reopen behavior and histories across Guards. Keep different organizations/customers isolated and test concurrent changes.
- [ ] **8.2 — Investigation ও approval UI.** Complete chronological evidence, affected scope, action risk/reversibility, approve/reject/expiry, execution results and rollback history. Wire all controls to authorized APIs and remove misleading placeholder/success states.
- [ ] **8.3 — SMTP email notifications.** Implement configured SMTP transport, templates, organization recipients and persisted delivery outcomes using a test mail server. Separate test sends from real recipient operations.
- [ ] **8.4 — Telegram workflow completion.** Complete incident-thread updates and registered-responder ack/status/approval replies with webhook verification, update deduplication and unambiguous short-lived action references. Cover stale replies and failed deliveries.
- [ ] **8.5 — WhatsApp notifications ও replies.** Implement configured Cloud API transport, webhook verification and registered-user reply authorization with templates and equivalent stale-action/replay protection. Verify request/response contracts with fixtures and document provider configuration.
- [ ] **8.6 — Voice-call alert adapter.** Implement a configured SIP/Twilio adapter for selected critical/down incidents, including delivery/call outcomes and explicit acknowledgement. Keep call initiation separate from an incident being acknowledged; use controlled transport tests.
- [ ] **8.7 — On-call, quiet hours ও escalation.** Implement org timezone, primary/backup contacts, severity/channel routes, suppression, retry/backoff and escalation timers. Preserve urgent policy, avoid duplicate storms and expose delivery failures/history.
- [ ] **8.8 — Shared operational console.** Complete incident filters/search/pagination, guard/capability statuses, alert configuration/test controls and audit navigation across all platforms. Exercise multi-channel scenarios with test transports and keep real credentials/configuration distinct from coding verification.

**Coding gate:** Fixture-driven events from all supported Guards connect to incident operations, configured test channels, replies, escalation and actionable dashboard history.

## Phase 9 — AI and reports (8 steps)

- [ ] **9.1 — Authorized context ও redaction.** Build bounded incident context with evidence references, affected scope and action results. Enforce org/customer/workspace authorization before redaction; test secret, body and unrelated-customer exclusion.
- [ ] **9.2 — AI provider adapters ও controls.** Implement Anthropic/OpenAI/Gemini/Ollama adapters behind the existing abstraction, scoped provider/model configuration, encrypted secret handling, disablement, timeouts and bounded retries. Use contract tests; model/API versions are selected and documented at implementation time.
- [ ] **9.3 — Structured explanation workflow.** Add asynchronous scheduling, schema validation, Bangla/English output, confidence and evidence references, with retry/failure states. Record provider/model/context version without logging sensitive prompts; AI cannot authorize actions.
- [ ] **9.4 — Incident analysis UI.** Show clearly labelled AI explanations alongside original evidence and action outcomes, generation state and authorized regeneration. Unsupported/failed outputs must not appear as verified system findings.
- [ ] **9.5 — Deterministic report data.** Build org/customer/server/site/mailbox/trunk/cluster report queries for health, findings, incident history, acknowledgement/containment timings and action results. Scope every query/export and distinguish observed facts from AI text.
- [ ] **9.6 — Report rendering ও export.** Provide dashboard report views and downloadable HTML/PDF/CSV as appropriate, with date ranges, source references and protected short-lived downloads. Apply retention/access rules and test report isolation and readable layouts.
- [ ] **9.7 — Scheduled summaries.** Implement organization-timezone daily/weekly summaries, configured recipients, optional AI narrative, delivery history and retry/deduplication. Test daylight/timezone boundaries and AI/provider outages without blocking factual reports.
- [ ] **9.8 — Full reporting flow.** Connect Linux/Windows/mail/web/voice/database/container/cluster scenarios to incident analysis and reports, including empty data, missing evidence and failed integrations. Ensure no business/pricing/plan dependency is introduced.

**Coding gate:** Authorized events and action outcomes generate reproducible factual reports and optional schema-valid AI explanations; automated tests use test providers/recipients.

## Phase 10 — Deployable build and handoff (8 steps)

- [ ] **10.1 — Build artifacts ও support matrix.** Produce versioned Linux amd64/arm64 and supported Windows agent artifacts, checksums/signatures, central images and Kubernetes operator manifests. Document supported versions and dependency/adapter licenses; add appropriate dependency/image scanning.
- [ ] **10.2 — Installer/configuration completion.** Finish verified-download Linux and Windows installers, configuration validation, enrollment UX, uninstall and local diagnostics. Never overwrite unrelated application/PBX/mail configuration blindly; preserve secrets and file permissions.
- [ ] **10.3 — Updates ও rollback.** Implement signed update manifests, compatibility checks, config/data migration behavior, restart/recovery and rollback for supported agents/operator/deployment artifacts. Test interrupted installation/update and the emergency disable path.
- [ ] **10.4 — Central deployment ও co-location.** Supply configurable single-server deployment with API/worker/web/Postgres/NATS/metrics, HTTPS, persistent storage, health checks and secrets. Allow coexistence with Meghly/other apps via configurable ports/domains/storage; keep internal services private. Include manual org provisioning and document single-host outage limitations.
- [ ] **10.5 — Backup, restore ও retention.** Implement database/report/metrics retention jobs as appropriate, scoped export/deletion behavior, backup scripts and automated restore/migration drills. Document what is and is not recoverable, including pending events and command state.
- [ ] **10.6 — Full automated verification.** Run all repository checks and controlled Linux/Windows/Postfix/Dovecot/PBX/Kubernetes plus scanner/notification/AI-adapter scenarios. Measure base-agent and auxiliary-tool resource use, ingest/queue lag and recovery; retain evidence. Fix coding failures without skipping tests.
- [ ] **10.7 — Operator documentation ও examples.** Provide install/configuration examples for central Kella, Linux, mail/PBX, Windows and Kubernetes; required ports/permissions, credentials, capabilities, diagnostics and rollback. Explain that a protected server runs an agent while the central panel can share another app's host.
- [ ] **10.8 — Deployable handoff.** Assemble artifacts, migration notes, configuration templates, checksums and a step-by-step user test checklist. Confirm every included step is implemented, report known limitations and leave the real-system verification register pending until the user supplies results. Do not mark a release production-validated or deploy to user hosts without a request.

**Coding gate:** All 80 steps and automated integration checks pass, documentation matches actual behavior, and the user can install the supplied artifacts and begin real-system testing.

## Real-system verification (user-run after coding completion)

These are not extra coding phases and do not imply an automated deployment request.

| Environment | Status | Evidence / reported bugs |
|---|---|---|
| Central Kella beside existing Meghly/other app | Pending user test | — |
| Linux server and actual firewall/service layout | Pending user test | — |
| Actual Postfix/Dovecot mail server and credential backend | Pending user test | — |
| Actual call-center PBX, trunks and carrier exceptions | Pending user test | — |
| Supported Windows host | Pending user test | — |
| Actual Docker/Kubernetes deployment | Pending user test | — |
| Real notification/AI credentials and scheduled reports | Pending user test | — |

Bug fixes follow user reports and update the applicable step's evidence/limitations. Preserve the distinction between an implemented feature, an automated test result and a real-system verification result.
