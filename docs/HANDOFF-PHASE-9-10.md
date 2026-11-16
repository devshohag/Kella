# Handoff: finish Phase 9 and Phase 10

Authorized 2026-11-16 by the owner. The agent receiving this file implements **all 16 steps (9.1–9.8, 10.1–10.8) in order, without stopping to ask for approval** (same authority as earlier phases; see "Working rules" in `CLAUDE.md`). Report once at the end, in Bangla, short.

Phases 1–8 and Graph G1–G4 are done and committed locally. Nothing is pushed; do not push until the owner says so.

## Where things stand

- `docs/ROADMAP.md` Phase 9 and Phase 10 are the source of truth for each step's text and the coding gate. Tick a step only with evidence (what was built, how it was tested), as in earlier phases.
- Open and unticked on purpose: Phase 6 steps 6.2, 6.7, 6.8. They need the owner to run `agent\fixtures\windows\verify-windows.ps1` in an elevated PowerShell. Do not tick them without `agent\.dev\windows-verify.log` showing the elevated tests passing. Phase 10 must carry them as a known limitation until then.
- `docs/GRAPH-ROADMAP.md` G5 (AI layer) is **not** part of this job. It depends on 9.1–9.2, so keep those reusable (see below) and leave G5 unticked unless the owner asks.
- Real-system verification (the table at the end of ROADMAP.md) stays "Pending user test". Never mark anything production-validated and never deploy to the owner's hosts.

## What already exists and must be reused

AI:
- `Kella.Core/Abstractions.cs`: `IAiProvider` (`AnalyzeIncidentAsync(redactedContextJson, language, ct)`) and `AiAnalysis(WhatHappened, Impact, RecommendedActions, CustomerNote, Confidence)`.
- `Kella.Core/Ai/Redactor.cs` with `RedactorTests`. There are **no provider implementations, no `Kella.Worker/Ai`, no context builder and no AI UI yet**. SPEC §13 defines the output schema and rules.
- Rule 4 in `CLAUDE.md` applies: no LLM calls on the ingest, aggregation, rule or playbook path. AI runs only in the worker, after an incident exists. AI never selects or authorizes an action.

Platform facts you will need:
- Multi-tenant scoping: every query goes through `KellaDbContext` with the organization filter; Postgres RLS `organization_scope` on tenant tables (new tables need RLS in their migration SQL and runtime grants in `deploy/postgres-runtime-grants.sql`). `IgnoreQueryFilters()` only where `CLAUDE.md` allows.
- Customer/workspace-restricted viewers must see only their own data in reports, exports and AI context. Test it.
- Incident detail API is in `Endpoints/DashboardEndpoints.cs` (already returns `graph: {impact, focus, highlight}`); UI in `web/src/pages/Incidents.tsx`. SPEC §15 puts an "AI analysis box" on the incident page.
- Alert channels (Telegram, email, etc.) are in `Kella.Infrastructure/Alerting`. Reuse them for scheduled summaries.
- Secrets: environment variables (`Kella__...`) or encrypted per-organization settings, like the AWS connector (`/api/settings/graph/aws`) and Cloudflare/Telegram settings. Never log prompts, keys or evidence bodies.
- Graph output (blast radius, risk scores, exposure, vulnerabilities, `/api/graph/.../report`) is deterministic and can feed 9.5 reports as factual sections.
- Checks before every commit are in `CLAUDE.md`. Docker-backed tests (Testcontainers Postgres 16, NATS) are part of the suite.

## Phase 9 guidance (decisions already made)

- 9.1 Build the context pack in code: incident, findings, at most 50 evidence rows, server facts, actions taken, evidence references. **Authorize first (org/customer/workspace), then redact.** Tests must prove secrets, message bodies, non-affected mailbox local-parts, phone numbers and unrelated-customer data never appear. Version the context shape (`contextVersion`). Keep it generic enough that G5 can pass a subgraph through the same path.
- 9.2 Adapters for Anthropic, OpenAI, Gemini and Ollama behind `IAiProvider`. Per-organization provider/model setting, encrypted key, disable switch, timeout, bounded retry with backoff. Pick current model IDs and API versions **at implementation time by checking each vendor's official docs**, record them in `docs/decisions/OPEN_QUESTIONS.md`, and do not hard-code from memory. Contract tests use an in-process fake HTTP server per vendor; no real network or keys in tests. Label test adapters as test adapters.
- 9.3 Async job (worker), JSON schema validation of the output, `en`/`bn` by organization language, confidence plus evidence references, explicit states (pending, running, succeeded, failed, unsupported). Store provider, model and context version, not the prompt. Failed or schema-invalid output is never shown as a verified finding.
- 9.4 Incident page shows the AI explanation clearly labelled as AI-generated, next to original evidence and action results, with generation state and an authorized "regenerate" (role-checked, audited, rate-limited).
- 9.5 Deterministic report queries per org, customer, server, site, mailbox, trunk and cluster: health, findings, incident history, acknowledge and containment timings, action results. Observed facts and AI text are separate fields. Every query and export is scoped.
- 9.6 Dashboard report views plus HTML, PDF and CSV downloads, date ranges, source references, short-lived protected download links, retention and access rules. Test cross-tenant isolation and that layouts render (screenshot headless Chrome for the HTML view; `google-chrome` and playwright are available in the working environment).
- 9.7 Daily/weekly summaries in the **organization's timezone**, recipients, optional AI narrative, delivery history, dedupe key per (org, period), retry. Test DST and timezone boundaries and that a provider outage never blocks the factual report.
- 9.8 End-to-end scenarios (Linux, Windows, mail, web, voice, database, container, cluster) into incident analysis and reports, including empty data, missing evidence and failed integrations. No business, pricing or plan logic anywhere.

## Phase 10 guidance

- 10.1 Versioned artifacts: Linux amd64/arm64 and Windows agent (Go cross-compile; set the version with `-ldflags`), checksums, central Docker images, Kubernetes operator manifests. Signing: use a documented signing scheme (minisign/cosign or an Ed25519 manifest) with the **private key kept out of the repo**; ship a verification step in the installers. Add dependency and image scanning to CI (Trivy is already used in Phase 7.3) and a licenses/support-matrix doc. New dependency or CI tool needs a one-line reason in the commit message.
- 10.2 `deploy/install.sh` and `deploy/install-windows.ps1`: verified download (checksum/signature), config validation, enrollment, uninstall, local diagnostics. Never overwrite existing Postfix/Dovecot/PBX/app configuration blindly; preserve secrets and file permissions. Test with the existing Docker mail fixture and, where possible, a Linux container.
- 10.3 Signed update manifest, compatibility check, migration behavior, restart/recovery, rollback, interrupted-update test, and the emergency disable path.
- 10.4 Central single-host deployment (compose and/or systemd) with API, worker, web, Postgres, NATS, metrics, HTTPS, persistent volumes, health checks. Ports, domains and storage configurable so it can sit beside Meghly or other apps; internal services private. Document manual organization provisioning and single-host outage limits.
- 10.5 Retention jobs (events partitions, reports, metrics), scoped export and delete, backup scripts, **automated restore and migration drill** in tests. Document exactly what is and is not recoverable, including pending events and command state.
- 10.6 Run every repository check plus the controlled Postfix/Dovecot/Linux/Kubernetes/scanner/notification/AI-adapter scenarios that can run here. Measure agent RSS (limit 50 MB), ingest lag and recovery; keep the evidence under `docs/evidence/`. Fix failures; never skip or delete a test.
- 10.7 Operator docs with examples: central install, Linux, mail/PBX, Windows, Kubernetes; ports, permissions, credentials, capabilities, diagnostics, rollback. Make clear that a protected server runs an agent while the central panel can share another host.
- 10.8 Handoff bundle: artifacts, migration notes, config templates, checksums, a step-by-step **user test checklist**, known limitations (including 6.2/6.7/6.8 if still open, the AWS connector and Spamhaus DQS being untested against real accounts), and the real-system verification register left at "Pending user test".

## Working rules for this job

- Follow `CLAUDE.md` exactly: small vertical slices with tests, one conventional commit per step (`feat(ai): ... (ROADMAP 9.1)`), checks green before each commit, tick the step with evidence, update `docs/SPEC.md` when behavior or contracts change, record ambiguities in `docs/decisions/OPEN_QUESTIONS.md` and continue with the simplest reasonable option.
- Do not start Phase 10 before the Phase 9 coding gate passes.
- Do not rename event types, routes or tables from the spec.
- Commit locally on the current branch. **Do not push.**
- Real API keys, AWS accounts and the owner's servers are not available; use fakes, label them, and leave real verification to the owner.
- Finish with: what changed, how it was tested, what remains pending for the owner (real-system register, Phase 6 Windows run, keys to set), in Bangla.
