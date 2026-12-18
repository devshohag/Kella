# Instructions for the coding agent

You are building **Kella**, a multi-tenant security and reliability platform. Read `docs/SPEC.md` fully before starting any task. The spec is the source of truth; if a task needs a spec change, change the spec in the same commit and say so.

## Current assignment

Phases 1–8 and Graph G1–G4 are done. **Phase 9 and Phase 10 (16 steps) are authorized to run end to end without per-step approval; read `docs/HANDOFF-PHASE-9-10.md` first.** Graph G5 is not part of that assignment.

> **Kella Lite (AppSumo edition):** full plan in `lite/KELLA-LITE-APPSUMO.md` (steps L0–L11). Start only when the owner says "Step L1 করো" (or L0).

## Repository layout

```
backend/                 .NET 10 solution (Kella.slnx)
  src/Kella.Core/            domain models, rules, playbooks, interfaces. No EF, no ASP.NET.
  src/Kella.Infrastructure/  EF Core DbContext, migrations, NATS, alert channels, AI providers
  src/Kella.Api/             ASP.NET Core minimal APIs (agent API + dashboard API)
  src/Kella.Worker/          background consumers: aggregator, rule engine, playbooks, alerts, AI
  tests/Kella.Tests/         xUnit tests
agent/                   Go agent (cmd/kella-agent, internal/...)
web/                     React + TypeScript + Vite dashboard
deploy/                  install.sh, systemd unit, docker files
docs/                    SPEC.md, design PDF, decisions/
docker-compose.yml       local stack
```

## How to run

```bash
docker compose up -d postgres nats victoriametrics      # infra
cd backend && dotnet run --project src/Kella.Api          # API on :5080
cd backend && dotnet run --project src/Kella.Worker       # workers
cd agent && go run ./cmd/kella-agent --config ./dev-agent.yaml
cd web && npm install && npm run dev                       # web on :5173
```

## How to check your work (run all before every commit)

```bash
cd backend && dotnet build -warnaserror && dotnet test
cd agent && gofmt -l . && go vet ./... && go test ./...
cd web && npm run build && npm run lint && npm test
```
Never commit with failing builds or tests. Never delete or skip a test to make it pass.

## What already exists (baseline to reuse)

- Backend: org-scoped models/migrations, auth/TOTP, agent API, dashboard/tenant/guard/alert APIs, NATS JetStream and local in-process fallback, incident/action pipeline, SSH and selected mail rules, baselines, IP reputation, Telegram workflows and AI redactor. Existing tests cover multiple API, rule, security, recovery and integration scenarios; verify actual coverage for the requested step.
- Agent: Linux enrollment/token storage, process detection, /proc heartbeat, auth/mail parsers, persistent disk event queue, gzip uploads, command polling and block/unblock/hold/release executors with existing safety checks. Durable command replay protection and the expanded platforms are roadmap work.
- Web: login/TOTP, Overview, Incidents/detail/actions, Servers/live setup, tenant/asset management, data-backed Mail/Web/Voice activity and alert routing. Activity screens do not imply full Guard engines or all specification features are implemented.
- Dev mode runs without Postgres (in-memory DB). `Kella:DevOrg:Enabled` bypasses login for local development; set it to `false` to use the login page.

## Working rules

1. **Follow the approved functional roadmap** in `docs/SPEC.md` §17 and `docs/ROADMAP.md` (10 phases / 80 steps). Read the requested step and its coding gate before implementation. Work only on the requested step unless more is authorized; do not start a phase before the prior coding gate passes. Record evidence and tick its checkbox in ROADMAP.md when complete. The user explicitly deferred real-server/mail/PBX testing until after coding; do not use pending user-run checks to block later coding phases or claim they passed. Preserve existing functionality and ignore superseded historical phase annotations.
2. **Small vertical slices.** One feature end to end (agent → API → worker → UI) per task, with tests.
3. **Event type names, API routes and table names in the spec are a contract.** Do not rename them.
4. **Hot path stays deterministic.** No LLM calls in ingest, aggregation, rules or playbooks. AI only in `Kella.Worker/Ai`.
5. **Tenant scoping.** Every query goes through `KellaDbContext` with the organization filter. `IgnoreQueryFilters()` is allowed only in: agent enrollment and agent token lookup (`AgentEndpoints.cs`), auth login and Lite signup (email lookup before an organization is known, `AuthEndpoints.cs`, `AppSumoEndpoints.cs`), migrations/seeding, and tests. Nowhere else.
6. **Every infrastructure-changing action** goes through `actions` + `agent_commands` + `audit_log`. No shortcuts.
7. **Agent safety.** Agent must refuse unsigned/expired commands, never block allowlisted IPs or the cloud endpoint IP, and keep RSS < 50 MB.
8. **Parsers need real log samples** in `agent/internal/parsers/testdata/` and table-driven tests.
9. **No secrets in code.** Configuration from environment variables (`KELLA__...`) and `appsettings.Development.json` only for local dev values.
10. **UI uses the design tokens** in `web/src/styles/tokens.css`, shared primitives in `web/src/styles/app.css`, and the screens in `docs/design/`. Page-specific styles go in a `*.module.css` next to the component. Sentence case, plain words, buttons name the action.
11. **Do not add new dependencies** without a one-line reason in the commit message. Prefer the standard library.
12. If something in the spec is ambiguous, write the question in `docs/decisions/OPEN_QUESTIONS.md`, choose the simplest reasonable option, note it there, and continue.

## Code style

- C#: nullable enabled, file-scoped namespaces, records for DTOs, `async` all the way, `CancellationToken` on every async method. Minimal API endpoints grouped per feature in `Endpoints/<Feature>Endpoints.cs`.
- Go: standard layout, `context.Context` first param, errors wrapped with `%w`, no global state except config, `slog` for logging.
- TypeScript: strict mode, functional components, TanStack Query for server state, API types in `web/src/api.ts` kept in sync with the C# DTOs.

## Commits

Conventional commits: `feat(mail): hold_sender actuator`, `fix(agent): handle log rotation`, `test(rules): outbound spike baseline`. Commit on the current branch; do not push unless asked.

## Definition of done for a task

- Code + tests written, all checks above pass.
- ROADMAP step checkbox ticked and evidence recorded if its coding criteria were completed; real-system verification remains separate.
- Short note of what changed and how it was tested in the final message.
