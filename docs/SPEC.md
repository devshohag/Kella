# Kella — Product & Technical Specification

Version 0.2 — Functional implementation scope approved 2026-11-09. Product name **Kella** (decided 2026-11-08; do not hard-code the brand outside `branding` config).

The separately approved generic mail-filter extension is specified in [MAIL-FILTER-INTEGRATION.md](MAIL-FILTER-INTEGRATION.md), with a [3-phase / 12-step checklist](MAIL-FILTER-ROADMAP.md). It adds `mail.filter_health`/`mail.filter_verdict` metadata events, deterministic health/volume rules, `/api/mail-security` and `/mail/security`, plus approved `release_filter_message`/`update_filter_policy` commands. Existing organization-scoped durable event/action/command/audit storage is reused. SMTP/filter engines and message content remain in the customer's mail system; no existing routes/tables are renamed.

This is the single source of truth for what to build. The coding agent must read this file and `CLAUDE.md` before every task. When code and this spec disagree, the spec wins unless a change to the spec is committed first.

The current implementation order and commandable acceptance checklist are in [ROADMAP.md](ROADMAP.md): **10 phases / 80 steps**. That document is part of this specification and supersedes historical phase numbers and phase annotations in code, comments and screenshots. The preserved previous specification is [archive/SPEC-v0.1.md](archive/SPEC-v0.1.md).

The user requested full functional coding before their real-server/mail-server/call-center tests. Each phase is gated by implemented behavior and automated checks; real-system verification is tracked separately and must not be claimed without evidence. Pricing, billing, packages, sales and commercial onboarding are excluded. Windows, Docker, Kubernetes and the five reviewed security integrations are included. The downloaded Shield commercial specification is a reference, not a wholesale replacement for these approved requirements.

---

## 1. Product in one paragraph

Kella is a multi-tenant security and reliability platform for organizations protecting their own infrastructure or their customers' infrastructure, including hosting/mail providers and VoIP/call-center operators. A Linux/Windows agent or Kubernetes operator reports supported facts, normalized events and capabilities to one central Kella panel. The platform correlates scoped evidence into incidents and executes explicitly permitted automatic or approved actions through registered executors. Server, Mail, Web, Voice, basic Database, Docker and Kubernetes capabilities share one rule/incident/action/audit engine. Alerts use dashboard, email, Telegram, WhatsApp and configured voice adapters; an asynchronous LLM only explains evidence and drafts reports. Integration availability and limits must be shown accurately.

**Core differentiator:** customer/asset-aware evidence. Attribute events, incidents and actions to the affected tenant and asset when known, or to directly owned organization/workspace infrastructure without inventing a customer. A provider should see "billing@rahmantraders.com was hijacked; 1 of 412 tenants affected; shared IP still clean" rather than only a blocked-IP count.

---

## 2. Glossary

| Term | Meaning |
|---|---|
| Organization | A Kella account (e.g. a hosting company or a direct business). Primary security isolation boundary; manually provisioned in this scope. |
| User | A person who logs into the dashboard. Belongs to one Organization. Roles: Owner, Admin, Responder, Viewer. |
| Server | A machine running the Kella agent. Belongs to an Organization. |
| Tenant | An end customer of the Organization (e.g. "Rahman Traders"). |
| Asset | A protected domain, mailbox, site, SIP trunk, database, container, endpoint or cluster. Organization-owned; tenant/customer and workspace ownership are optional planned extensions. |
| Workspace | Optional operational grouping within one organization, with scoped permissions; no market-specific signup flow. |
| Guard | A protection module: Server, Mail, Web, Voice, Database, Container. Enabled per server by auto-detection. |
| Event | A normalized fact reported by an agent or produced by the cloud (e.g. `mail.auth_failed`). |
| Signal | An aggregated metric window computed from events (e.g. failed logins per IP per 10 min). |
| Rule | Deterministic detection logic that turns signals into a Finding. |
| Finding | A rule match with severity, evidence and suggested actions. |
| Incident | One or more related Findings grouped by tenant + type + time window. |
| Action | Something done to infrastructure: `block_ip`, `hold_sender`, … Executed by the agent. |
| Playbook | Mapping from a Finding type to automatic and approval-required Actions. |

---

## 3. Users and primary jobs

1. **On-call engineer at a provider** — "Wake me only for real emergencies, tell me what happened in one message, let me fix it from my phone."
2. **Provider owner / manager** — "Show me that my customers are safe, which tenants cause trouble, and give me reports I can send to customers."
3. **Internal responder or scoped customer user** — "Show me only the environments and evidence I am authorized to access." A separate white-label tenant portal is deferred.

---

## 4. System architecture

```
 Customer servers                         Kella cloud
 ┌─────────────────────┐   HTTPS 443   ┌──────────────────────────────────────────┐
 │ kella-agent (Go)    │──────────────▶│ Ingest API  (ASP.NET Core)               │
 │  - detectors         │   events,     │   └▶ NATS JetStream  (event bus)          │
 │  - collectors        │   metrics,    │        ├▶ Signal Aggregator (worker)      │
 │  - log tailers       │   heartbeat   │        ├▶ Rule Engine (worker)            │
 │  - actuators         │◀──────────────│        │    └▶ Incident Manager            │
 └─────────────────────┘ signed commands│        │         ├▶ Playbook Runner        │
                                         │        │         ├▶ Alert Router           │
                                         │        │         └▶ AI Analyst (async)     │
                                         │        └▶ Event Store                     │
                                         │ PostgreSQL (state) · VictoriaMetrics      │
                                         │ (metrics) · Object storage (reports)      │
                                         │ Dashboard API + React web app             │
                                         └──────────────────────────────────────────┘
```

Key decisions:

- **Agent connects outbound only.** No inbound port on customer servers. Commands are fetched by long-poll (`GET /api/agent/commands?wait=30`), not pushed.
- **Hot path is deterministic.** Detection and containment never call an LLM. AI runs asynchronously after an incident exists.
- **One backend codebase**, multiple processes: `Kella.Api` (HTTP) and `Kella.Worker` (consumers). Both reference `Kella.Core` and `Kella.Infrastructure`.
- **Multi-tenancy by `OrganizationId`** on every row, enforced in EF Core global query filters. A request can never read another organization's data.
- **One central deployment, many protected systems.** The central dashboard/API/workers/storage may share a host with Meghly or another app if ports, data, credentials and capacity are separated. Remote systems run the applicable agent/operator; the central host can also run an agent. A single central host is not high availability: its failure stops its panel/processing until recovery.
- **Common platform, platform-specific execution.** Share protocols and domain logic across Linux, Windows and Kubernetes, with explicitly supported collectors/executors and least-privileged permissions.

---

## 5. Tech stack (fixed — do not substitute without updating this spec)

| Area | Choice |
|---|---|
| Backend | .NET 10, ASP.NET Core minimal APIs, EF Core 10, Npgsql |
| Workers | .NET 10 `BackgroundService` in `Kella.Worker` |
| Event bus | NATS JetStream (`NATS.Net` client), file-backed durable consumer with explicit acknowledgement. An in-process `Channel<T>` is a non-durable local development fallback only. |
| Database | PostgreSQL 16 |
| Metrics | VictoriaMetrics (Prometheus remote-write compatible) |
| Agent | Go 1.24 baseline, platform-specific Linux/systemd and Windows/service implementations; static Linux builds without CGO; dedicated scoped Kubernetes operator |
| Web | React 19 + TypeScript + Vite, React Router, TanStack Query, plain CSS modules with design tokens (see §15). No UI kit. |
| Auth | Email + password (ASP.NET Identity), TOTP 2FA, JWT access + refresh cookies. Agents authenticate with per-server keys. |
| AI | `IAiProvider` interface; implementations: Anthropic, OpenAI, Gemini, Ollama (local). |
| Alerts | SMTP email, Telegram Bot API, WhatsApp Cloud API and selectable Twilio / Meghly Voice adapters. |
| Infra | Docker Compose for dev; containers for prod. |

---

## 6. Data model (PostgreSQL)

All tables have `id uuid pk`, `organization_id uuid not null` (except `organizations`), `created_at timestamptz`, `updated_at timestamptz`.

The schema below describes the existing v0.1 baseline. Approved extensions in §19 and ROADMAP Phase 1 require explicit migrations and compatibility tests; they are not claims that those columns/tables already exist. In particular `assets.tenant_id` becomes nullable for directly owned resources. Preserve existing IDs, event names and `/servers`/`/tenants` routes while introducing platform/workspace metadata. Existing plan strings are inert legacy metadata; do not build subscription/entitlement logic.

```
organizations(id, name, plan, settings jsonb)
users(id, organization_id, email, password_hash, name, role, totp_secret, phone, telegram_chat_id,
      failed_login_count, lockout_until null)   -- lockout after 5 failures (see 16)
servers(id, organization_id, name, hostname, public_ip inet, os, cpu_count, ram_mb,
        agent_version, key_hash, status[pending|online|offline|disabled],
        last_seen_at, detected jsonb, guards text[])
tenants(id, organization_id, name, external_ref, contact_email, contact_phone, plan, status)
assets(id, organization_id, tenant_id, server_id, kind[domain|mailbox|site|sip_trunk|database|container],
       identifier text, meta jsonb, unique(organization_id, kind, identifier))
events(id, organization_id, server_id, tenant_id null, asset_id null, ts, module, type,
       severity, source_ip inet null, attrs jsonb)            -- range-partitioned by ts, 30-day retention
findings(id, organization_id, rule_code text, tenant_id null, server_id, severity, title, summary,
         evidence jsonb, first_seen, last_seen, incident_id)
incidents(id, organization_id, number int, tenant_id null, server_id null, type, severity,
          status[open|contained|resolved], title, summary, opened_at, contained_at, resolved_at,
          ai_analysis jsonb null)
actions(id, organization_id, incident_id null, server_id, kind, params jsonb,
        mode[auto|approval], status[pending_approval|queued|sent|succeeded|failed|rejected|expired|reverted],
        requested_by, approved_by null, expires_at null, result jsonb, created_at, executed_at)
agent_commands(id, server_id, action_id, payload jsonb, signature, status, fetched_at, acked_at)
rules(id, organization_id null /* null = built-in */, code, enabled, params jsonb)
alert_routes(id, organization_id, severity, channels text[])
alert_deliveries(id, organization_id, incident_id, channel, recipient, status, sent_at, reply)
audit_log(id, organization_id, actor_type[user|system|agent], actor_id, verb, target, data jsonb, ts)
baselines(id, organization_id, entity_kind, entity_id, hour_of_week, p50, p95, updated_at)
```

Rules for the agent:
- Every write that changes infrastructure or settings also writes `audit_log`.
- `incidents.number` is per organization, sequential, shown as `INC-2041`.

---

## 7. Event contract (agent → cloud)

`POST /api/agent/events` — gzip JSON, max 1 MB, batch of up to 1,000 events.

```json
{
  "agentVersion": "0.1.0",
  "serverId": "uuid",
  "sentAt": "2026-11-08T02:14:03Z",
  "events": [
    {
      "id": "ulid",
      "ts": "2026-11-08T02:14:01.123Z",
      "module": "mail",
      "type": "mail.auth_failed",
      "severity": "info",
      "sourceIp": "45.148.10.92",
      "attrs": { "user": "billing@rahmantraders.com", "service": "imap", "method": "PLAIN" }
    }
  ]
}
```

Existing event contracts to retain as their collectors are completed in ROADMAP Phases 2–5 (names are stable API — never rename):

| Type | Module | Required attrs |
|---|---|---|
| `server.heartbeat` | server | `cpuPct, memPct, diskPct, load1, uptimeSec` |
| `server.file_changed` | server | `path, change, previousMode, mode` |
| `server.windows_rdp_failed`, `server.windows_rdp_succeeded` | server | `eventId, name?` and optional source IP from RemoteInteractive logon records |
| `server.windows_activity` | server | `eventId, signal, name?` |
| `server.windows_malware` | server | `eventId, status, threatId?` |
| `database.health`, `database.auth_failed` | database | Exact `database` asset key, `engine`, status or failure count. Health observations may include listener scope, TLS mode and connections. |
| `container.source`, `container.inventory`, `container.lifecycle` | container | Scope and source status, exact container name and immutable ID, health, image digest, ports and lifecycle evidence. |
| `container.scanner`, `container.vulnerability` | container | Trivy status and database freshness, immutable image digest, advisory, package, installed/fixed version and severity. |
| `kubernetes.source`, `kubernetes.inventory`, `kubernetes.warning` | kubernetes | Enrolled cluster, selected namespace, typed workload identity, health or Warning reason. |
| `container.runtime`, `container.runtime_status`, `kubernetes.runtime`, `kubernetes.runtime_status` | container or kubernetes | Falco rule, severity and exact target, or source readability and observed drops. |
| `server.ssh_auth_failed` | server | `user` |
| `server.ssh_auth_succeeded` | server | `user, method` |
| `server.service_down` / `server.service_up` | server | `service` |
| `server.package_updates` | server | `total, security` |
| `mail.auth_failed` | mail | `user, service` |
| `mail.auth_succeeded` | mail | `user, service, country?` |
| `mail.message_queued` | mail | `sender, recipients, size, queueId` |
| `mail.queue_size` | mail | `active, deferred` |
| `mail.campaign_confirmed` | mail | dashboard-confirmed send time on a mapped customer/workspace |
| `web.request_summary` | web | `site, rpm, status5xx, uniqueIps, topPaths[]` (1-minute rollups, not raw requests) |
| `web.source_status` | web | `site, service, status, cpuConfigured` |
| `web.malware_scan` | web | `site, scanner, status, path?, sha256?` |
| `voice.sip_auth_failed` | voice | `user?, userAgent?, trunk?, service?` |
| `voice.sip_auth_succeeded` | voice | `user?, trunk?, service` |
| `voice.call_started` | voice | `trunk, destination?, direction, callId?` |
| `voice.call_ended` | voice | `trunk, direction, callId, outcome?` |

Raw logs never leave the server in this scope. The agent parses locally and sends normalized events or bounded rollups.

Ingest resolves tenant and asset from organization- and server-scoped asset mappings. Exact mailbox/site/trunk identifiers take precedence; mailboxes and sites may fall back to a mapped domain. Unknown identifiers stay unattributed. Wire event IDs remain stable across upload retries; JetStream and the event store suppress duplicate delivery. The worker acknowledges only after rule processing and event storage complete.

ROADMAP 1.4 adds a compatible schema/platform/received-time envelope and persistence-before-detection handoff. Organization ownership always comes from authenticated credentials. New metadata must have a documented protocol version/default; agents must not be forced through an unversioned field/route rename. Preserve the existing 1 MB decompressed / 1,000-event limits. Validate timestamps and attribute schemas, and add new platform event types explicitly as their collectors are implemented.

---

## 8. Agent (Go)

### 8.1 Install
```
curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --key <enrollment-key>
```
Supported: Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64) (amd64/arm64, systemd required).
The central API serves `/install.sh` with the cloud URL, signed-release URL and
pinned release public key baked in (the enrollment key is never baked in).
`install.sh` preflight-checks OS/arch/systemd, installs prerequisites with
apt/dnf/yum/zypper, downloads the signed release bundle for the arch, verifies its
signature and checksums before installing, writes `/etc/kella/agent.yaml`,
installs `kella-agent.service` and starts it. Re-running upgrades/repairs with
rollback on a failed start; `--diagnostics` and `--uninstall` work the same
way. SELinux stays enforcing (files are relabeled with `restorecon`); the
agent's own `inet kella` nftables table coexists with firewalld and never
flushes other rules. Prerequisites install via apt/dnf/yum/zypper by distro
family; auth log auto-detection covers `/var/log/auth.log`,
`/var/log/secure` and `/var/log/messages` with journald fallback
(openSUSE/Amazon Linux 2023 defaults); security-update counts come from
apt-check, dnf/yum `--cacheonly` or zypper `--no-refresh` local metadata.
CloudLinux: agent runs as root outside CageFS/LVE. Legacy EOL CentOS 7 /
CloudLinux 7 / Amazon Linux 2 install best-effort with a loud warning; if
nftables is unavailable the agent is monitor-only and reports capability
`executor.nft=unavailable-monitor-only` (dashboard pill) instead of
failing. Not supported: Alpine (no systemd), Arch, FreeBSD, Windows in
Lite.

### 8.2 Enrollment
1. Agent calls `POST /api/agent/enroll` with enrollment key + host facts.
2. Cloud returns `serverId` and a per-server `agentToken` (store at `/etc/kella/token`, mode 0600).
3. All later calls send `Authorization: Bearer <agentToken>`.

### 8.3 Detectors (run at start and every 6 h)
Detect by binary path, running process and listening port:

| Detect | Enables |
|---|---|
| always | Server Guard |
| `postfix`, `exim4`, `dovecot` | Mail Guard |
| `nginx`, `apache2`/`httpd`, `php-fpm*`, `node`, `dotnet` | Web Guard |
| `asterisk`, `freeswitch`, `kamailio` | Voice Guard |
| `postgres`, `mysqld`/`mariadbd`, `redis-server` | Database |
| `dockerd` | Containers |

Report as `PUT /api/agent/facts` → `servers.detected`, `servers.guards`.

The table maps discovery candidates, not verified protection. ROADMAP 2.1 adds configuration/version/source/permission checks and explicit capability states; process-name detection alone must not establish that a Guard is operational.

### 8.4 Collectors
- `/proc` metrics every 15 s → `server.heartbeat` every 60 s (avg). The authenticated cloud ingest stores the heartbeat and receipt. A worker exports host metrics to VictoriaMetrics through its JSON lines import endpoint and retries unexported receipts within the 30-day retention window. The dashboard reads scoped heartbeat history from the event store.
- Log tailers (inotify, handle rotation): `/var/log/auth.log` or journald, `/var/log/mail.log`, nginx access log (rollups), Asterisk `full` log.
- Parsers live in `agent/internal/parsers/<name>.go` with table-driven tests using real log samples in `testdata/`.
- Linux Docker-host mail collection can opt into `mailDocker.socket` and up to eight exact `mailDocker.sources` (`name`, `service: postfix|dovecot`). It uses GET inspect/log requests with Unix seconds/nanoseconds for Docker's `since`/`until` parameters, bounded polling and persistent source checkpoints; normalized mail events retain source timestamps and stable replay IDs. It starts from activation, needs retained Docker logs to recover an interruption, and reports unavailable/oversized/unordered streams as degraded. Safe HTTP status codes remain available in request failures; daemon bodies and transport details stay out of diagnostics. This does not enable Docker control or replace a mail-filter bridge. See [LIVE-GUARD-INTEGRATIONS.md](LIVE-GUARD-INTEGRATIONS.md).
- Linux package-update probes allow 45 seconds and retry failures after one minute; successful probes retain the six-hour refresh interval. Probe failure is not a zero-update result.
- Dovecot authentication parsing accepts the direct-log `Info:` prefix as well as the existing syslog format for IMAP, POP3 and submission. Authentication outcomes still require their explicit login/failure markers and supported user/IP fields; unrelated or diagnostic messages do not become login events. This preserves the existing event schema and source-derived replay IDs.

### 8.5 Actuators
Commands arrive via long-poll. The v2 agent sends `X-Kella-Command-Version: 2`. The cloud signs each envelope with Ed25519, covering the protocol version, target server ID, action ID, command ID (the nonce), kind, parameters and expiry in Unix seconds. The agent verifies the signature and server identity before execution and rejects unsupported versions, expired commands and unknown kinds. When a command is ready, legacy clients receive HTTP 426. The API upgrades unexpired queued v1 commands to v2 on delivery to upgraded agents. ROADMAP 1.7 also requires durable execution deduplication/results, safe acknowledgement retry and credential rotation/revocation.

The Linux agent records a command claim under its configured state directory before execution. It saves the result and retries acknowledgement across restarts. If execution is interrupted before the result is saved, the agent reports an unknown outcome and leaves the operation for manual verification. The API keeps the first acknowledgement and can redeliver unexpired commands after two minutes. Previously delivered v1 commands are not upgraded for redelivery.

| Command | Implementation | Reversible |
|---|---|---|
| `block_ip {ip, ttlSec}` | nftables set `kella_block` with timeout | yes (`unblock_ip`) |
| `unblock_ip {ip}` | delete from set | — |
| `hold_sender {sender}` | Postfix: add to `check_sender_access` hash map with `HOLD`, `postmap`, reload | yes |
| `release_sender {sender}` | remove + `postsuper -H` for that sender's held queue IDs | — |
| `reset_mailbox_password {sender}` | rotate one mailbox credential in an explicitly configured Dovecot passwd-file, flush the authentication cache and revoke sessions | — |
| `delete_held_messages {sender, queueId}` | purge one exact long queue ID from the Postfix hold queue after matching its envelope sender | — |
| `cap_site_cpu {site, pct}` | systemd slice `CPUQuota` for the site's php-fpm pool | yes |
| `restore_site_cpu {site, pct}` | clear the approved runtime quota when the dedicated unit still has the recorded cap | — |
| `restrict_voice_trunk {trunk, controlId}` | set one Asterisk AstDB key used by an opt-in outbound dialplan guard | yes |
| `restore_voice_trunk {trunk, controlId}` | clear that exact key if it still belongs to the original restriction | — |
| `quarantine_site_file {site, path, sha256}` | reconfirm and move a file from the configured scan root to local quarantine | yes |
| `restore_site_file {site, path, sha256}` | restore a quarantined file to its original path after explicit approval | — |
| `run_check {name}` | built-in diagnostic (e.g. `postqueue -p` summary) | — |

Safety rules: never block IPs in the allowlist (`/etc/kella/allowlist`, agent config, or org allowlist from cloud), the IP the agent uses to reach the cloud, the server's own interface/public addresses, or private, loopback, link-local, multicast, CGNAT and other reserved ranges. An address with a successful SSH login on that server in the last 30 days is trusted: failed logins still create an incident and alert, but auto-block is suppressed and the incident explains why; the agent also persists trusted SSH addresses locally as a second enforcement layer. Enrollment offers to add the dashboard visitor's current IP to the audited org allowlist and passes the allowlist into the new agent config. Blocks always expire: the default is 24 hours, a repeat offender within seven days escalates to 72 hours and then seven days, and the dashboard shows expiry plus one-tap unblock. Max 5,000 blocked IPs; every executed command is acked with result.

Mail remediation uses the standard active `/etc/postfix` instance and a leading explicit `check_sender_access hash:/etc/postfix/sender_access` in `smtpd_sender_restrictions`, including service overrides for that setting. Because the hold is keyed on the envelope sender, the agent also requires `smtpd_sender_login_maps` and `reject_authenticated_sender_login_mismatch` (or `reject_sender_login_mismatch`) ahead of any `permit_*` in the sender, relay or recipient restrictions of every smtpd service; otherwise a compromised login could change `MAIL FROM` and send around the hold, so sender containment reports as unavailable. Holding a sender also moves its mail already in the active and deferred queues to the hold queue. Releasing removes the map entry and reloads Postfix before releasing held mail, and a retried release finishes any held mail left behind. The agent marks its own hold entries. Existing unmarked entries are operator-managed. Purge requires `enable_long_queue_ids = yes`, a single long Postfix queue ID and an executed hold linked to the incident.

The supported credential adapter uses a locally configured `actions.dovecotPasswdFile` under `/etc/dovecot`. Set it to the active Dovecot passwd-file passdb with a regular mode-0600 or mode-0640 file readable by Dovecot auth, exact lowercase mailbox keys, a root-owned configuration directory, and working local `doveadm` authentication-cache and session commands. The agent rotates the credential to an undisclosed random password, then flushes the cache and kicks sessions. The mail administrator provisions the replacement login through the existing account management workflow. SQL, LDAP and other credential backends require their own adapters. Destructive changes require explicit Owner/Admin approval in the dashboard.

### 8.6 Resource budget
< 50 MB RSS, < 1% CPU average on a 4-core server. Buffer events on disk (`/var/lib/kella/queue`, max 100 MB) when the cloud is unreachable.

These remain base Linux agent targets to be measured, not measured guarantees. Auxiliary scanners/runtime engines have separate documented resource budgets. Windows and Kubernetes components require their own supported-platform measurements.

The agent persists events before upload and removes only the successfully uploaded batch. At 100 MB, new events are rejected with an error log; already queued events are preserved. Upload batches are bounded by count and uncompressed size.

---

### 8.7 Windows agent

| Target | Support |
|---|---|
| Windows 11 x64 | Native console and Windows service builds. Uses local Windows Event Log, Service Control Manager and Win32 metrics. |
| Windows Server 2022 / 2025 x64 | Same adapter contract on member or standalone servers. The elevated CI suite is configured for Windows Server 2025. |
| ARM64, 32-bit Windows and domain controllers | Outside the verified support matrix. |

Build the Windows executable from `agent` with `go build -o kella-agent.exe ./cmd/kella-agent`. Copy `deploy/windows-agent.example.yaml` to `agent.yaml`, enter the Kella URL and the one-use key from Servers, and run the following from an elevated Windows PowerShell prompt with the installer in the current directory.

```powershell
.\install-windows.ps1 -Operation Install -AgentPath .\kella-agent.exe -ConfigPath .\agent.yaml -ReadSecurityLog
.\install-windows.ps1 -Operation Start
```

The installer registers `KellaAgent` for automatic startup and recovery. The service runs as Local Service with its own service SID by default. `-ReadSecurityLog` adds that identity to the local Event Log Readers group. Grant access to separately restricted channels through their Windows permissions. The installer grants only administrative accounts and the service identity access to its files. `%ProgramData%\Kella\agent.yaml` holds settings and `%ProgramData%\Kella\state` holds the token, upload queue and checkpoints. Keep those defaults for service installations. If setting custom token or state paths, apply the same ACLs. `Stop`, `Restart`, and `Uninstall` use the same script. Uninstall keeps the protected configuration and state for an authorized reinstall.

Windows sends CPU, physical RAM use, system-volume use, uptime, and the state of named Windows services. Security and System channels are enabled by default. Their availability indicates read access. Event production depends on the local audit policy for Logon, User Account Management, Security Group Management, and Process Creation. The agent reads the most recent five minutes on first start and resumes from a local per-channel checkpoint thereafter. Security log collection covers 4624 and 4625 RemoteInteractive records, account creation 4720, additions to BUILTIN\\Administrators 4732, and selected elevated process starts 4688. System 7045 records service installations. Command lines and raw Event Log messages stay local.

File monitoring uses explicitly configured local drive paths under `fileIntegrity.paths`, excludes reparse points, and caps each scan at 2,048 entries and 64 MiB of content hashing. Files above 4 MiB use metadata comparisons. Set `windows.defender: true` to relay Microsoft Defender Antivirus Operational detections and the provider's quarantine, restoration and failure results (1116–1119, 1009–1010). Defender performs scanning and remediation under the host's policy. Kella records the results using the event ID, status and optional Defender threat ID.

The `windows.rdp_bruteforce` rule detects eight failed RemoteInteractive logons from the same IP in five minutes. Both organizations and agent configuration can exempt trusted addresses. `windows.security_activity` flags local administrator additions, installations from user-writable paths, and elevated process starts from those paths. `windows.defender` raises incidents on detections and action failures. The Servers view shows Windows capabilities, diagnostics and recent activity alongside shared metrics, file changes and incident history.

Response is opt-in. Set `windows.firewallPort` to the local RDP TCP port, set `actions.dryRun` to `false`, and install with `-RunAsLocalSystem` on a host where the Windows Filtering Platform requires that privilege. The dashboard offers a 15-minute signed block after approval. The filter matches one remote IP and the configured local TCP port. Agent-side checks refresh the organization policy and protect the cloud endpoint. Revert removes the matching Kella filter. Windows removes temporary filters when the filtering session or agent process ends.

### 8.8 Database, Docker and Kubernetes Guard

**PostgreSQL container authentication.** A database source may opt into `authDockerSocket` and `authDockerContainer` instead of `authLog`. This Linux-only adapter uses bounded Docker Engine inspect/log GET requests for one exact container, persistent checkpoints and stable event IDs, and queues each failure before advancing its checkpoint. One container/socket pair may be configured only once. Its observations cover authentication failures across that PostgreSQL instance, attributed to the configured logical source name; the log does not establish the attempted database or customer. It accepts the existing SQLSTATE prefix or the verified default English stderr prefix's explicit password-authentication FATAL. Other default-prefix failures and localized messages are outside this adapter's coverage. Usernames, message bodies and SQL text are discarded. Source readiness is `source.database_docker.<name>`; health retains the existing `postgresql-log`/`log-unavailable` contract. Collection starts at activation and recovery depends on Docker retaining logs. Readiness does not establish that a failure has occurred or an incident threshold was met. No PostgreSQL logging change or database response action is required.

**Database.** On a Linux agent, configure up to 16 `databases` entries with `name`, `engine` (`postgresql` or `mysql`) and `dsnEnv`. The DSN stays in the agent service environment. For PostgreSQL use a dedicated login with `CONNECT` on the monitored database. PostgreSQL's built-in read-only statistics supply connection counts. For precise PostgreSQL failure observations, export a dedicated readable log with `log_line_prefix` set to `%m [%p] %e ` and set `authLog` to its absolute path. The agent reads the PostgreSQL fatal authentication SQLSTATE and discards the message. For MySQL 8.4 use a dedicated read-only login and grant `SELECT` on `performance_schema.host_cache` where authentication counts are required. Authentication observations cover connections recorded by that cache, which can be disabled, evicted or reset. Local socket connections and other activity not recorded by MySQL are outside that counter. Network DSNs should verify the database's TLS certificate. A broad bind is evidence of listener configuration. Network reachability depends on the surrounding network controls. Register `Database` assets with the exact local source `name`. [PostgreSQL logging](https://www.postgresql.org/docs/17/runtime-config-logging.html) · [MySQL host cache](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-host-cache-table.html)

**Docker.** Set `docker.socket` to an authorized Unix socket for Engine API v1.44. The preferred monitoring setup uses a local read-only proxy with the path and method allowlist in `deploy/docker-observer.nginx.conf`. Restrict the observer socket to the agent account and the upstream Docker socket to the proxy. A read-only mount of the upstream socket does not enforce read-only API methods. The inspect endpoint can include container configuration data. Kella projects named inventory and risk fields and drops environment variables, logs, entrypoints and labels from the payload. Inventory observes up to 32 containers per minute. Docker retains a finite lifecycle history. Inventory records show last observation time. Register `Container` assets using lowercase container names on the reporting server. [Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.44/)

**Trivy.** Configure `docker.scanner.executable`, `cacheDir` and up to four exact registry image digests under `images`. An opted-in digest must first be observed by Docker inventory. Refresh the cache using the installed Trivy's database-only update workflow as a separate operator task. The agent schedules a vulnerability-only scan every six hours and reports missing, stale, failed and limited results. It reads images from the registry by digest and extracts package/advisory evidence without running those images. Each scan has a 100-second process deadline, a 2 MiB JSON output budget and at most 128 projected findings. Limited reports retain higher-severity findings first. Registry credentials can be set through the supported `TRIVY_USERNAME`, `TRIVY_PASSWORD` and `TRIVY_TOKEN` environment variables. [Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/)

**Kubernetes.** Build the dedicated operator image from `deploy/kubernetes/Dockerfile`. Set the HTTPS Kella URL, unique cluster name and authorized `namespaces` in `operator.yaml`. Create the `kella-enrollment` Secret with a one-use key in the `kella-operator` namespace. Apply the operator manifest and adapt `namespace-role.yaml` once per selected namespace. Use a separate enrollment and PVC for each cluster. The deployment uses a dedicated ServiceAccount and a rotating projected API token. The Kella credential is stored on the PVC and can be replaced using the existing rotation response and `-replace-credentials` with the operator configuration. For removal, delete the per-namespace Roles/Bindings and any optional cluster node or rollout permissions, then remove the Deployment. Delete the storage claim only when the enrollment and queued data can be discarded.

Kubernetes watches Warning events with namespace-scoped resource versions and periodically lists Pods, Deployments and Services. Each list reports its configured collection bounds. Node inventory requires explicit `nodes: true` and `node-role.yaml`. For exact asset ownership use `Container` assets with `namespace/deployment/name`, `namespace/pod/name` or `namespace/service/name` on that enrolled cluster. The agent checks its local namespace scope in addition to Kubernetes RBAC. [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/)

**Configuration and runtime.** `docker.excludeFindings` and `kubernetes.excludeFindings` contain exact inventory targets whose configuration findings should be suppressed. Inventory remains visible. Configuration evidence includes broad port binding, host networking/PID namespace, privileged containers, Docker socket mounts and Kubernetes NodePort or LoadBalancer Service type. Falco uses `runtime.falcoLog` for newline-delimited JSON and `runtime.writerUid` for the trusted writer UID. Provide a dedicated regular file with owner-only write access and restricted parent directories. For Kubernetes, use a trusted Falco producer that writes into a dedicated shared volume. The operator resolves only selected namespace/pod records. Driver setup and kernel permissions belong to Falco. The panel distinguishes a readable source from observed event drops. [Falco output channels](https://falco.org/docs/concepts/outputs/channels/)

**Response.** A local opt-in, a signed command, exact asset ownership and dashboard Owner/Admin approval are required. `docker.pauseContainers` lists exact opted-in names. Use a separately authorized socket that permits the scoped pause/unpause calls when enabling control. The agent checks the immutable container ID and keeps the operation owner in its protected state directory. For Kubernetes set `pauseRollouts` to explicit `namespace/name` Deployments and adapt `rollout-role.yaml` with exact `resourceNames`. Pause prevents further rollout changes and keeps existing Pods running. Resume checks the original control marker, Deployment UID and current resource version. A concurrent resource-version change triggers a bounded re-read and identity recheck. The dashboard shows requests, results and matching recovery operations. Docker pauses and Kubernetes rollout pauses remain until cleared through the authorized recovery operation. Both controls default to dry-run.

## 9. Detection rule contracts (Server, Mail, Web and Voice)

Rules are C# classes implementing `IRule` in `Kella.Core/Rules`. Params are overridable per organization.

| Code | Signal | Default threshold | Severity | Playbook |
|---|---|---|---|---|
| `ssh.bruteforce` | failed SSH per IP / 10 min | ≥ 10 | warning | auto `block_ip 24h` |
| `mail.bruteforce_ip` | `mail.auth_failed` per IP / 10 min | ≥ 10 | warning | auto `block_ip 24h` |
| `mail.bruteforce_account` | failed logins on one mailbox / 30 min, ≥ 20 distinct IPs | ≥ 200 | warning | alert only |
| `mail.new_country_login` | successful login from a country not seen for this mailbox in 90 days | — | warning | alert only |
| `mail.outbound_spike` | messages queued by one sender / 10 min vs. its own 30-day hourly p95 | > 20× and > 100 msgs | critical | approval: `hold_sender`, then optional password reset |
| `mail.account_takeover` | `mail.bruteforce_account` or `new_country_login` followed by `outbound_spike` on same mailbox within 2 h | — | critical | approval: `hold_sender`, then optional password reset or held message purge |
| `mail.queue_growth` | deferred queue size | > 5,000, or +300%/h once the queue holds ≥ 100 (configurable: `Kella:Mail:QueueDeferredThreshold`, `QueueGrowthFactor`, `QueueGrowthFloor`) | warning | alert |
| `mail.local_outbound_spike` | messages submitted through Postfix pickup (sendmail, PHP `mail()`) by one Unix uid / 10 min | > 100 (`Kella:Mail:LocalSubmissionThreshold`) | critical | alert only: local submissions have no SASL login and cannot be held by sender |
| `mail.ip_reputation` | confirmed SMTP sending IP checked every 15 min against 36 public DNSBL zones (SpamCop, Barracuda, UCEPROTECT 1–3, PSBL, WPBL, SORBS, SpamRATS, Mailspike, DroneBL, blocklist.de and others; full list in `IpReputationService.PublicZones`) and, when `Kella__Mail__SpamhausDqsKey` holds a Spamhaus Data Query Service key, Spamhaus ZEN via `zen.dq.spamhaus.net` | listed (127.0.0.x, x ≥ 2) on any source; not-listed only when at least half (and ≥10) of configured sources answer clean | warning | alert; resolves on delisting |
| `server.cpu_high` / `mem_high` / `disk_high` | 5-min avg | 90% / 90% / 85% | warning | alert |
| `server.down` | no heartbeat | 3 min | down | alert all channels |
| `server.service_down` | service stopped | 1 min | critical | alert |
| `web.spike` | site rpm vs. 7-day same-hour baseline | > 5× | warning | run classifier (§10) |
| `voice.sip_bruteforce` | `voice.sip_auth_failed` per server, trunk and IP / 5 min | ≥ 20 | warning | approval: `block_ip 24h` for mapped trunks |
| `voice.toll_fraud` | international calls per trunk / 15 min vs. baseline, or destination in high-risk prefix list | > 10× or any high-risk | critical | approval: block trunk outbound |

### 9.1 Voice Guard setup and evidence

Map each trunk as a `SipTrunk` asset on its reporting server. Agent YAML uses `voice.provider`, `voice.trunks`, and optional `voice.accounts` to map known authentication accounts to exact trunk keys.

- For Asterisk, use `provider: asterisk`, `securityLog` for a dedicated PJSIP SECURITY log, `callLog` for dedicated CEL CSV, and `timezone` if timestamps lack offsets. In `cel_custom.conf` use five CSV-quoted fields in order: event type, user-defined type, event time, `CHANNEL(uniqueid)`, and event-extra JSON. Enable the CEL `USER_DEFINED` event. Emit `KELLA_START` and `KELLA_END` on the same channel for this trunk. The extra string is `trunk|inbound-or-outbound|prefix-or-unknown` on start and `trunk|direction|outcome` on end. Outcomes are `answered`, `busy`, `no-answer`, `failed`, or `unknown`. The checked-in Asterisk fixture shows the exact CSV mapping and guard pattern.
- For FreeSWITCH, configure `provider: freeswitch` and `eventSocketPort` with an Event Socket listener bound to IPv4 loopback. Set `KELLA_FREESWITCH_EVENT_PASSWORD` in the agent service environment. The agent subscribes to bridge execution, hangup completion and Sofia registration failures. Explicit dialplan variables `kella_trunk`, `kella_direction` and optional `kella_destination_prefix` identify the tracked channel. Registration successes require positive authentication evidence before Kella can record them. FreeSWITCH trunk mutations are unsupported. Kamailio reports an unsupported source.
- Call events carry an opaque call ID and optional configured destination prefix of up to four digits after `+`. Use country or region prefixes only. The collector projects approved fields and keeps full numbers, audio, SIP credentials and raw log lines local. Peak concurrency is measured from matched call intervals in the displayed sample.
- Owners/Admins set allowed and high-risk prefixes on each trunk. Allowed prefixes take precedence. The volume branch compares the preceding 15 minutes with the corresponding windows from the prior seven days, with at least three nonempty historical intervals and five recent calls. The worker respects the organization IP allowlist before evaluating SIP abuse. The default SIP threshold and window can be configured through `KELLA__Voice__SipFailureThreshold` and `KELLA__Voice__SipWindowMinutes`.
- Asterisk restriction uses `voice.restrictTrunks` as an explicit opt-in. Load a `kella-guard-<trunk>` context with extension `s` as in the fixture and invoke it before dialing that trunk. Agent-side control verifies the active context, applies the AstDB key and confirms the result. This gates new outbound calls through that context. Restore verifies the original control ID and leaves other trunk keys intact. Validate routing on the actual PBX before enabling production restrictions.

Baselines: compute per entity (mailbox, site, trunk) in the Signal Aggregator; store rolling hourly percentiles in Postgres table `baselines(entity_kind, entity_id, hour_of_week, p50, p95, updated_at)`. Until 24 h of data exist, use fixed thresholds only.

---

## 10. Web spike classifier: "real customers or attack?"

The Linux adapter uses explicit `webSites` entries with a lowercase hostname, `server: nginx` or `server: apache`, and a dedicated `accessLog` using common/combined format. Map each hostname as a Site asset on its reporting server. Optional `trustedSignals: true` enables a log suffix of `country=CC browser=1` from a trusted local proxy or application. Use `-` for unknown values. The agent emits counts without raw addresses or URL segments outside its fixed path categories. The verifier checks the active process's on-disk configuration tree under `/etc` for a single literal hostname and dedicated access-log assignment. Layouts such as wildcard names, shared logs, dynamic include paths and service containers in a different mount namespace remain unsupported.

`KELLA__Web__MinimumRpm` and `KELLA__Web__SpikeMultiplier` configure the default floor and multiplier. The baseline uses the 95th percentile of one-minute samples from the same UTC hour on the previous seven days, with a fixed floor until 30 samples are available. A Mail Guard Owner/Admin can confirm a sent campaign for a mapped customer and workspace. The classifier uses matching confirmation from the hour ending at the traffic sample, once sufficient traffic evidence exists. Configure `cpuUnit: kella-site-<site>.service` only for an active dedicated systemd service under `/etc/systemd/system`. The runtime limit starts from an unlimited quota and requires explicit playbook configuration and approval.

For Cloudflare, provision an initially disabled, dedicated exact-host rule in each intended zone ruleset. Set `KELLA__Web__Cloudflare__<org-id-without-hyphens>__<asset-id-without-hyphens>__<mode>__<field>` with mode `challenge` or `rate-limit`, and fields `Site`, `ZoneId`, `RulesetId`, `RuleId` and `Token`. Use zone-scoped credentials. An Owner/Admin requests, approves and can revert the action. The worker verifies the provider target and records both the action and rollback. The approval gives a 15-minute window. Provider downtime can delay rollback. Keep the rule and credential in place until the corresponding action is reverted.

With optional `scanRoot` below `/var/www`, the Linux agent schedules one ClamAV process at a time in a separate systemd service with CPU, memory and runtime limits. The host supplies ClamAV and maintained signatures. The agent separately reports stale signatures, scan failures and detections. Findings can include a site-relative path and a content hash. An Owner/Admin requests and explicitly approves quarantine or restore from the incident. The agent checks the exact hash and reconfirms detections before quarantine. Remediation supports administrator-owned regular files and directories, with a state directory on the same filesystem as the site so moves can preserve ownership and avoid overwrites. Quarantine files stay under the private agent state directory. Restoring intentionally puts the approved file back at its original path. Scanner resource measurements on real hosts remain pending.

Deterministic score, no AI. Inputs from `web.request_summary` rollups:

| Signal | Points to customers when |
|---|---|
| Share of requests from the site's usual countries | within ±10% of baseline |
| Distinct IP networks (/24 or ASN) | grows with traffic |
| Share hitting login / xmlrpc / wp-login | not increased |
| Share of non-browser clients (no cookies / JS) | not increased |
| Cart / checkout path share (if e-commerce paths configured) | stable or increased |
| Tenant sent a campaign email in the last hour (from Mail Guard) | yes |

Score ≥ 0.7 → "real traffic": suggest/auto (if enabled) `cap_site_cpu` to protect neighbours, enable cache, never block.
Score ≤ 0.3 → "attack": auto Cloudflare challenge (if integration connected) + per-IP rate limit.
Between → alert with evidence, human decides.

---

## 11. Incidents and playbooks

- A Finding joins an open Incident with the same `(organization, tenant or server, type family)` within 2 h; otherwise opens a new one.
- Incident `status`: `open` → `contained` (all auto actions succeeded) → `resolved` (human or auto after 24 h quiet).
- Playbook definition (YAML in `Kella.Core/Playbooks/*.yaml`):

```yaml
finding: mail.account_takeover
auto:
  - kind: hold_sender
    params: { sender: "{{finding.evidence.mailbox}}" }
approval:
  - kind: reset_mailbox_password
    label: "Reset password and sign out all sessions"
  - kind: delete_held_messages
    label: "Delete held messages"
    danger: true
notify: critical
```

- Approval actions expire after 24 h. Approval is possible from the dashboard and by replying to a WhatsApp/Telegram alert (§12).
- ROADMAP 1.8 adds per-scope policy, alert-only defaults for new scopes, action risk/preconditions, idempotency and emergency pause. Disruptive actions require approval by default; destructive actions require elevated explicit confirmation and cannot be enabled implicitly. All actions record target, actor, reason, expiry, result and audit evidence, with a defined rollback path where possible. AI never selects or authorizes an infrastructure mutation.

---

## 12. Alerting

Severity → channels is configured per organization (`alert_routes`). Defaults:

| Severity | Dashboard | Email | Telegram | WhatsApp | Voice call |
|---|---|---|---|---|---|
| info | ✓ | | | | |
| warning | ✓ | | ✓ | | |
| critical | ✓ | ✓ | ✓ | ✓ | |
| down | ✓ | ✓ | ✓ | ✓ | ✓ |

Rules:
- The dashboard keeps delivery records per incident. Telegram posts increases in severity and newly offered approvals as replies within each recipient's conversation.
- The organization timezone and quiet window defer informational and warning notifications on phone channels. Critical and down notifications bypass the quiet window.
- Configure primary and backup responders in Alert settings. The default escalation window is 10 minutes. After that window, an unacknowledged critical or down incident is sent once to the backup roster.
- Reply commands (Telegram and WhatsApp) require a registered organization-wide Responder, Admin or Owner and a reply to a corresponding delivery in production. `ack` acknowledges and `status` returns the incident summary. Numbers map to the immutable choices in that delivery for up to 15 minutes, subject to the action's own expiry and approval policy. Use the dashboard for destructive and infrastructure approval.
- The delivery worker resumes queued records after restart. An explicit SMTP 4xx or HTTP 429 is retried up to three times with backoff. Interrupted requests with an unknown outcome appear as uncertain. Twilio call completion and DTMF acknowledgement are distinct.
- Scheduled summary emails are covered by Phase 9.7.

Provider settings are read from the API and Worker service environments. The settings screen shows which transports are available. Test sends go to the signed-in admin's own registered contact and appear in the audit log.

| Provider | Settings |
|---|---|
| SMTP | `Kella__Smtp__Host`, `Kella__Smtp__Port`, `Kella__Smtp__From`. STARTTLS is enabled by default. Supply `Kella__Smtp__Username` and `Kella__Smtp__Password` for authenticated relays. Use `Kella__Smtp__StartTls=false` only for an unauthenticated test relay or a trusted local relay on the same host. |
| Telegram | `Kella__Telegram__BotToken` and `Kella__Telegram__WebhookSecretToken`. Register `/api/hooks/telegram` with Telegram using the matching secret and enter each responder's private chat ID in the dashboard. |
| WhatsApp | `Kella__WhatsApp__OrganizationId`, `Kella__WhatsApp__PhoneId`, `Kella__WhatsApp__Version`, `Kella__WhatsApp__Token`, `Kella__WhatsApp__Template`, `Kella__WhatsApp__Language`, `Kella__WhatsApp__AppSecret` and `Kella__WhatsApp__VerifyToken`. Configure one approved template with one positional body parameter and subscribe to messages on `/api/hooks/whatsapp/{organizationId}`. The configured sender is bound to one organization in this deployment. [WhatsApp Cloud API](https://developers.facebook.com/documentation/business-messaging/whatsapp/overview/) |
| Twilio Voice | `Kella__Voice__AccountSid`, `Kella__Voice__AuthToken`, `Kella__Voice__From` (E.164) and `Kella__Voice__CallbackBase` (public HTTPS URL on port 443). The adapter constructs the signed status and DTMF callback paths for each call. [Twilio webhook validation](https://www.twilio.com/docs/usage/security) |

For restricted database deployments, apply the notification migration and reapply `deploy/postgres-runtime-grants.sql` before starting the API and Worker.

Message template (critical):
```
🔴 Critical: {{incident.title}}
{{incident.summary_short}}

✅ {{auto action 1 result}}
✅ {{auto action 2 result}}

Reply 1 to {{approval 1 label}}
Reply 2 to open the incident
```

---

## 13. AI Analyst

- Triggered asynchronously when an incident is opened or escalates, and for the daily summary.
- Input is a versioned context pack built from an authorized incident, affected scope IDs, limited server status and capacity facts, up to 50 finding/event evidence rows, and up to 30 action outcomes. Evidence includes stable references and allowlisted typed facts. Customer- and workspace-restricted requests omit shared server facts.
- The projection excludes raw logs, free-form incident text, arbitrary collector attributes, action parameters, raw command output, customer names and mailbox addresses. It checks organization, customer and workspace ownership before collecting evidence. `Kella.Core/Ai/Redactor.cs` supplies the text redaction rules.
- The worker stores one analysis job per incident and queues a fresh job after a severity increase or reopen. Results include `what_happened`, `impact`, `recommended_actions`, `customer_note`, `confidence` and `evidence_refs`. The worker validates field types, length limits, confidence and references before persistence. The incident view labels generated text and displays the worker state. Language follows the organization's `en` or `bn` setting.
- Organization-wide admins choose the provider via `/api/settings/ai`. AI is initially disabled. Configure the same `Kella__Ai__KeyEncryptionKey` on the API and Worker for hosted-provider credentials, or configure `Kella__Ai__OllamaUrl` for a trusted local model. [Provider defaults](decisions/OPEN_QUESTIONS.md#phase-92-provider-defaults)
- The AI never triggers actions by itself.

Operational reports at `/reports` show observed incident, finding, command outcome and health references for an authorized range. Reports distinguish AI-generated explanations from observations. CSV, HTML and PDF export observed facts. Downloads require the active account and scope that issued the five-minute link. Site, mailbox and trunk reports target their registered asset; cluster reports target the server reporting Kubernetes data.

Admins can set daily and weekly summary email times and recipients under Reports. The worker derives periods from the organization's alert timezone and records a delivery per recipient and period. Optional narrative uses existing successful explanations. Unavailable AI does not delay factual summaries.

---

## 14. API surface and compatibility baseline

Agent API (bearer agent token):
```
POST /api/agent/enroll
PUT  /api/agent/facts
POST /api/agent/events
GET  /api/agent/commands?wait=30
GET  /api/agent/firewall-policy
POST /api/agent/commands/{id}/ack
```

Dashboard API (JWT cookie, organization scoped):
```
POST /api/auth/login | /api/auth/refresh | /api/auth/logout
GET  /api/overview                       # counts, tenant grid states, active incidents
GET  /api/servers | /api/servers/{id}
GET  /api/servers/enrollment-keys/{id}/server # server enrolled using this key, for live setup status
POST /api/servers/enrollment-keys
GET  /api/tenants | /api/tenants/{id}
POST /api/tenants | PUT /api/tenants/{id}
POST /api/tenants/{id}/assets
GET  /api/workspaces | POST /api/workspaces
GET  /api/assets | POST /api/assets | PUT /api/assets/{id}
GET  /api/incidents?status=open | /api/incidents/{id}
POST /api/incidents/{id}/resolve
POST /api/actions/{id}/approve | /api/actions/{id}/reject
GET  /api/mail/summary | /api/web/sites/{id}/traffic
GET  /api/settings/alerts | PUT /api/settings/alerts
POST /api/settings/alerts/test
GET  /api/audit
GET  /api/guards/{module}                # mail, web or voice activity, assets and active incidents
```

Dashboard infrastructure actions require Owner, Admin or Responder. Tenant/asset and alert-routing writes require Owner or Admin; Viewers have read-only access. Guard activity pages expose received data; adding these pages does not mark later-phase collectors, classifiers or external integrations complete.
Webhooks in: `POST /api/hooks/telegram`, `POST /api/hooks/whatsapp` (verify signatures).

All list endpoints: cursor pagination `?cursor=&limit=` (max 200). Errors: RFC 7807 problem+json.

The roadmap extends this surface for manual organization provisioning, scoped settings/policies, capabilities, integrations, diagnostics, Windows/Kubernetes identities, reports/exports and audit. Existing public routes/types remain compatible; publish contracts and authorization tests with each new route. No billing, trial, public commercial signup or market-specific console routes belong to this scope.

---

## 15. Web app

The public landing page is at `/` and includes a sample incident demo. Hourly charts (Overview attack attempts, Mail and Voice failed/successful logins, Web events) count every event of the last 24 UTC hours, returned as `attacks` on `GET /api/overview` and `hourly` on `GET /api/guards/{module}`, and are drawn as in `docs/design/kella-screens.html`. The Risk Map is on by default: with `Kella:Graph:EnabledByDefault` (set for the worker and the central deployment) graph maintenance turns it on, audited as `graph.enabled`, for every organization that has never set the flag; an Owner or Admin can still turn it off. At `/login`, Owner and Admin accounts enter the administration panel at `/admin`. The authenticated operations overview is at `/panel`. Each panel uses the existing organization and role permissions.

Screens (see `docs/design/Kella-Frontend-Design.pdf`):
1. Overview — status headline, tenant grid (one square per tenant), active incident card, servers table, attacks-blocked chart.
2. Incident detail — timeline, AI analysis box, pending approvals, impact, top source IPs.
3. Web Guard site view — traffic chart with event markers, classifier evidence table, actions taken.
4. Mail Guard — login chart, unusual senders, IP reputation matrix, protection rules toggles. Each DNSBL source shows its current result (listed, not listed, query refused, lookup failed or not configured) and its history of changes. Public Spamhaus mirrors are never queried: they refuse shared and cloud resolvers and are free only for non-commercial use.
5. Alerts settings — severity × channel matrix, on-call, quiet rules, test alert.
6. Add server — install command, live detection steps, risks found.

Design tokens (must be used; do not invent new colors):
```
--canvas #E9EDF1  --surface #FFFFFF  --ink #0E1A2B  --muted #5B6778  --faint #8A95A4
--line #D6DDE5    --rail #13233A     --rail-ink #AEBBCD
--crit #D7263D    --warn #E08A0B     --ok #1C9C74   --info #2F5BEA
Font: IBM Plex Sans (UI), IBM Plex Sans Condensed (big numbers), IBM Plex Mono (IPs, commands only)
Radius: 10px panels, 8px buttons, 20px pills. Sentence case everywhere. No ALL-CAPS labels.
```
Copy rules: say what happened in plain words ("Hijacked mailbox sending spam"), never vague ("Anomaly detected"). Buttons name the action ("Reset password", not "Submit").

Complete the shared panel through each feature's roadmap step, including loading/error/empty states and explicit capability/permission/adapter failures. Add Windows, database/container/cluster views, policy/action controls, audit and report views as their engines are implemented. A visible page is not proof that collection or protection is active. Do not create a separate sales or package-selection experience.

---

## 16. Security of Kella itself

- Agent tokens stored hashed (SHA-256) server-side; rotate via dashboard.
- Commands signed with Ed25519; private key only in the cloud's secret store.
- Org isolation: EF Core global query filter on `OrganizationId` + integration test that tries cross-org access on every endpoint.
- Rate limits on all public endpoints; login lockout; mandatory TOTP for Owner/Admin.
- Every user and system action in `audit_log`; audit log is append-only (no UPDATE/DELETE grants for the app role).
- Secrets via environment variables only. No secrets in repo, logs or AI prompts.
- Dependency scanning in CI (`dotnet list package --vulnerable`, `govulncheck`, `npm audit`).
- Planned functional requirements include tested RLS/app-role isolation, session/refresh revocation, CSRF protection, endpoint rate limits, agent identity/rotation, command replay protection, signed artifacts, scoped integration secrets and auxiliary-tool permission controls. Apply organization/workspace/customer scope to every background query, cache, AI context and report/export. Completion requires implementation evidence, not this requirement list alone.

---

## 17. Functional roadmap and coding gates

The authoritative commandable checklist is [ROADMAP.md](ROADMAP.md), with **10 phases and 80 steps**. Every phase has eight numbered steps and a coding gate. These numbers replace the earlier v0.1 phase sequence; older phase annotations in comments/design documents are historical only.

| Phase | Scope | Step IDs | Coding status |
|---|---|---|---|
| 1 | Core access and security engine | 1.1–1.8 | Pending verification/completion |
| 2 | Linux Server Guard; file integrity and threat intelligence | 2.1–2.8 | Pending verification/completion |
| 3 | Mail Guard | 3.1–3.8 | Pending verification/completion |
| 4 | Web Guard; malware-scanner integration | 4.1–4.8 | Pending verification/completion |
| 5 | Voice / call-center Guard | 5.1–5.8 | Pending verification/completion |
| 6 | Windows agent | 6.1–6.8 | Implemented. Elevated Windows service and filtering verification pending. |
| 7 | Database, Docker, Kubernetes; vulnerability/runtime integrations | 7.1–7.8 | Implemented and verified in controlled fixtures. Real-system acceptance pending. |
| 8 | Incidents and notifications | 8.1–8.8 | See Phase 8 coding gate in [ROADMAP.md](ROADMAP.md#phase-8--incidents-and-notifications-8-steps) |
| 9 | AI and reports | 9.1–9.8 | Implemented. Controlled reporting, provider and delivery checks passed. |
| 10 | Deployable build and handoff | 10.1–10.8 | Implemented. Local release and integration checks passed. Real-system acceptance pending. |

The old foundation completion and incomplete real-system criteria are preserved in [archive/SPEC-v0.1.md](archive/SPEC-v0.1.md). Existing implementation is reused. New checkboxes begin unchecked because their expanded criteria have not been verified; this is not a claim that existing functionality was removed.

When the user requests `Step X.Y করো`, implement that step and its applicable checks, update its evidence and checkbox, and stop without starting the next step unless authorized. Do not block subsequent coding phases on user-run real-server checks: the user requested real installation/testing after functional coding. Track real Linux/mail/PBX/Windows/Kubernetes/notification verification separately in ROADMAP.md and fix reported bugs afterward. A coding gate is not a production-readiness or commercial-release claim.

---

## 18. Excluded or deferred work

- Pricing, packages, payments, subscriptions, trials, billing/usage entitlements, sales/CRM and commercial self-service onboarding.
- Four market-specific consoles, reseller/white-label portals and advanced enterprise SSO/SCIM, residency or compliance certification.
- A proprietary full antivirus/EDR/exploit-prevention engine, ransomware file-recovery engine, global volumetric DDoS scrubbing network or full SASE/Zero Trust access gateway.
- A full SIEM replacement or a managed SOC service. Existing external security engines may supply scoped findings through explicit adapters.
- Raw log/email-body/call-audio ingestion, unrestricted remote shell and LLM-controlled detection/response decisions.
- Deployment-marker correlation and capacity forecasting are deferred beyond this functional scope.

Windows, Docker and Kubernetes are explicitly **included** in current Phases 6–7; the former Windows/Kubernetes non-goal is superseded. Organization isolation, optional customer/workspace scope, permissions, audit and operational backup/restore remain included even though commercial account flows are excluded.

---

## 19. Approved functional extensions and migration requirements

### 19.1 Account and ownership compatibility

- Keep Organization as the shared panel's primary isolation boundary. An unrelated company receives a separate organization/account; a provider's end customer is a Tenant within that organization.
- Add audited manual organization/owner provisioning and optional workspace grouping. Directly owned assets must not require a fake customer record.
- The local `org-admin` command provisions, lists, configures and disables organizations using operator database access. `organizations.DisabledAt` is nullable so existing accounts remain active after migration. Disabled organizations retain their records. Dashboard, agent and webhook access check current status, including access with previously issued credentials. Creation, configuration and disable operations record the supplied operator identifier in the audit log.
- Introduce nullable tenant/workspace ownership, scoped permission associations and cross-reference constraints with explicit migrations. Preserve existing data/IDs and API compatibility.
- Step 1.2 adds organization-scoped workspaces and nullable tenant/workspace links on assets. The mapping API requires a server and checks all three references against the active organization. PostgreSQL enforces these references with composite foreign keys. Existing mappings retain their IDs and start without a workspace. Organization-wide roles govern these endpoints. Workspace-specific authorization follows in Step 1.3.
- Ingest takes the workspace from the matched asset. Events, findings and incidents retain the workspace recorded at detection time, and incident correlation and timeline queries include it. Mapping edits apply to future events.
- The ownership migration rejects existing orphaned or cross-organization asset references. Repair those mappings before retrying the migration. A downgrade requires assigning directly owned assets to a tenant first and removes workspace grouping.
- Add revocable session state and a tested RLS/app-role strategy; only authorized users/workers can operate within their scope. Document privileged migration/maintenance behavior separately.
- Generalize platform/node metadata through compatible extensions; do not rename existing servers/tenants tables/routes solely for branding or terminology. Publish any necessary versioned aliases and migration behavior before use.

### 19.2 Security integration boundaries

- File integrity monitoring reports configured path changes and evidence, not sensitive file contents.
- Malware scanning integrates a maintained supported engine, with update/health reporting, resource controls and explicit quarantine/restore approval where supported. No silent external file upload.
- Vulnerability scanning maps installed package/image versions to sourced findings and fix metadata; report stale/unavailable databases and uncertain applicability.
- Runtime integration normalizes sourced host/container/Kubernetes detections with exact rule/source identity and permission/driver status. It does not imply full EDR or automatic exploit prevention.
- Threat-intelligence enrichment adds source/time/confidence and handles unknown/unavailable/clean results honestly. It is not sufficient on its own for disruptive action.
- Evaluate adapter licenses, version compatibility, permissions and resource usage during the implementing step. ClamAV, Trivy and Falco are examples rather than mandatory dependencies or already shipped functionality.

### 19.3 Platform and action support

- Linux uses its supported logs/journald/systemd/nftables interfaces. Windows uses native Event Logs, service/metrics/file interfaces and registered scoped actions. Never emulate generic remote shell execution.
- Database scope is basic PostgreSQL/MySQL health, authentication and exposure/configuration findings. Docker scope includes inventory, lifecycle, health and selected configuration/runtime/vulnerability findings.
- Kubernetes uses a dedicated scoped identity/operator and least-privileged namespace/RBAC configuration, not an assumed all-seeing host agent.
- Document supported Postfix/Dovecot credential backends and PBX adapters. Password reset, message purge, trunk restriction and workload changes require exact target checks and appropriate approval; no action is reported successful when its executor/backend is unsupported.
- External service credentials and real platform configuration are user-provided at deployment/testing time; test adapters must be labelled as such. Unknown interface details must be recorded and resolved rather than hidden behind placeholder results.

### 19.4 Deployment and reports

- One central Kella server can host dashboard/API/workers/Postgres/NATS/metrics beside another application with configurable ports, domains, storage and secrets. Remote agents/operators send normalized telemetry; mail/PBX services remain on their existing hosts.
- Ship protected reports/exports, scheduled summaries, operational retention and backup/restore procedures. Scope factual evidence and AI context to authorized ownership and clearly label generated analysis.
- Produce signed/versioned artifacts, verified installers, compatible updates and rollback instructions, including co-location and single-host failure limits.
- Retain separate records for implemented code, automated integration evidence and user-run real-system verification. Hardware sizing remains a workload-based estimate until measured.

### 19.5 Risk Map graph foundation

The Risk Map is an optional per-organization module (`graph.enabled`, set by Owner/Admin through `PUT /api/settings/graph`, audited). Its plan and evidence live in `docs/GRAPH-ROADMAP.md`. Nodes and relationships are stored in the `graph` schema under the same organization row-level security as other tables. Inventory comes from Kella's own tables and is reconciled every ten minutes. Authentication failures and mail logins are aggregated into one relationship per target and source with a count. Removed inventory keeps its node for incident history. Reads (`/api/graph/status`, `/api/graph/nodes`, `/api/graph/nodes/{id}/neighborhood`) are bounded to depth 6, 50,000 rows and 5 seconds per query, and customer- or workspace-restricted viewers see only their own relationships. Limits: `Kella:Graph:MaxNodes` (100,000), `MaxEdges` (500,000), `MaxAttackers` (10,000), `AttackerTtlDays` (30), `LoginTtlDays` (90).

Analysis (`/api/graph/nodes/{id}/blast-radius`, `/exposure`, `/shared`, `/campaigns`, `/risk`, `/vulnerabilities`, `/report`) is materialized after each reconciliation and returned with `computedAt`; interactive queries are limited to two concurrent per organization. Graph rules `graph.campaign`, `graph.sip_exposed_under_attack`, `graph.shared_ip_mailbox_attack`, `graph.cloud_open_sensitive_port`, `graph.cloud_lb_vulnerable` and `graph.cloud_broad_iam` are alert-only and follow rule policy; cloud findings without a linked agent server become organization-level incidents. The optional read-only AWS connector (`/api/settings/graph/aws`) stores a role ARN, regions and a Kella-generated external ID; Kella assumes the role with its own deployment credentials (`AWS_*` environment variables or an instance role), collects hourly with only `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `ec2:DescribeAddresses`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth`, `iam:ListInstanceProfiles`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies` and `iam:GetRolePolicy`, and audits every call. The Risk Map page is `/risk-map`.

### 19.6 Live Guard integration presentation and provider adapters

The 2026-12-05 repair adds one-minute coalesced source-readiness reporting, explicit Mail/Database setup warnings, and the [mail-filter validation, conflict and history rules](MAIL-FILTER-INTEGRATION.md#validation-conflicting-revisions-and-history). Conflicting same-time observations do not authorize controls or establish a current verdict. Historical actions retain their original evidence authorization across revisions. Process discovery and an empty dashboard remain distinct from an operating collector.

Risk Map rendering groups omitted loaded nodes by type with searchable member pages and aggregate relationship counts; actual nodes and stored graph data remain authoritative. Dense labels are shown on interaction. Meghly Voice is an opt-in alternative voice transport using HTTPS `POST /v1/calls`, tenant-scoped provider credentials, explicit Kella organization binding and stable delivery idempotency. Only Critical/Down incident calls and explicit channel tests are accepted; an accepted call is not an answered call. AI summaries reuse asynchronous Gemini with org-scoped encrypted credentials and an explicit central credential-storage readiness indicator. Configuration, limitations and separate live checks are documented in [LIVE-GUARD-INTEGRATIONS.md](LIVE-GUARD-INTEGRATIONS.md).

### 19.7 Kella Lite edition

`Kella:Edition` selects the product edition: `Full` (default, this specification) or `Lite`, the
AppSumo Linux server guard specified in `lite/KELLA-LITE-APPSUMO.md`. Pricing, licensing,
self-signup and plan limits are allowed **only** in the Lite edition; §18 exclusions still apply to
Full. Lite returns 404 for Mail/Voice/Database/Docker/Kubernetes guard, Risk Map and
tenant/workspace endpoint groups, and runs as a separate deployment with its own database.
Direct Lite self-signup requires email verification (hashed 48h token via
`Kella:Smtp:*`, resend cooldown 5 min) before agent enrollment; AppSumo buyers are verified by
AppSumo and skip it, and legacy accounts are grandfathered. AI is available in Lite strictly as BYOK (buyer's own Claude/GPT/Gemini/OpenRouter/custom
key, encrypted at rest, never returned to the UI): incident explanations, an optional weekly
report summary, and a read-only MCP endpoint (`POST /mcp`, per-org hashed bearer token,
list_servers/list_monitors/list_incidents only). AI is never in the ingest/rules/playbook
hot path, output is labeled AI-generated, and every Lite feature works with AI off. Lite
monitors are checked from the central worker: HTTP(S)/TCP uptime (private/reserved targets are
refused). A down incident needs 3 consecutive failures plus a confirmation re-check; when the
operator configures a second-location checker (`Kella:Monitoring:SecondaryChecker:Url/Secret`,
`deploy/secondary-checker.py`, HMAC-signed, config-only URL), that location must also fail
before the incident opens, and an unreachable checker falls back to the local re-check. Without
it, checks are single-location and UI/docs must say so. Monitors also include cron heartbeat ping URLs, a public per-organization status page showing only monitor
name/status/uptime, and SSL/domain expiry plus IP blacklist checks (steps L4/L5).
CVE Watch: the agent reports key package versions (`server.software_snapshot`, 6-hourly:
OpenSSH, nginx, Apache, PHP, MySQL/MariaDB, PostgreSQL, Docker, OpenSSL, kernel) and the
worker matches them against the CISA KEV catalog (`Kella:CveWatch:*`, file-cached,
fail-soft). KEV rarely carries affected ranges, so matches are labelled `version`
(catalog text mentions the installed major.minor) or `product` (product-level warning;
distro backports may already be patched) — never exact-range claims. New exposure opens
a `cve.exposed` incident (deduped per server+CVE), resolution on update/removal.
