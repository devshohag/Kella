# Kella Graph — Risk Map module roadmap

Scope approved: 2026-11-15. **5 phases, 40 commandable steps.** This document extends [ROADMAP.md](ROADMAP.md) and follows its rules: send `Step G1.1 করো`, `Step G1.2 করো`, and so on. Implement only the requested step. Record evidence under each step before ticking it. Run the repository checks from `CLAUDE.md` before each commit. Real-system verification is tracked separately and must not be claimed without evidence.

## Decisions (source of truth for this module)

1. **Module, not a separate product.** Graph ships inside Kella as the "Risk Map" capability: its own worker (`Kella.Worker.Graph` or a graph consumer inside `Kella.Worker`), its own PostgreSQL schema (`graph`), its own API surface (`/api/graph/...`), its own dashboard tab, enabled per organization by feature flag. Kella Protect must work fully with the flag off.
2. **PostgreSQL, not a graph engine.** Nodes and edges are two tables in the `graph` schema with `OrganizationId` on every row, covered by the existing RLS strategy. Traversal is a bounded breadth-first walk (one indexed query per depth level) with hard depth, row and time caps. Apache AGE or an external engine (Memgraph/Neo4j) is a later option behind the same query layer, never a prerequisite.
3. **Relationships, not events.** The graph stores current relationships with aggregates (`count`, `firstSeen`, `lastSeen`) on edges. Raw events stay in the event store and VictoriaMetrics. One attacker IP with 10,000 attempts is ONE `attacked_by` edge.
4. **Deterministic analysis first, AI on top.** Every detection, score and prioritization is an application-level query or rule with reproducible output. AI (reusing Phase 9 adapters) only selects from a fixed query-template catalog, explains results in Bangla/English and drafts remediation text. AI never authorizes or executes actions, and the module is fully usable with AI disabled.
5. **Passive analysis only.** The module reads facts, events and scan results already collected under authorization. No active scanning or exploitation of customer infrastructure; anything active stays out of scope pending explicit written customer consent as a separate feature.
6. **Positioning.** Sold as the "Kella Graph" tier/add-on above Kella Protect. Target buyers: hosting, mail, VoIP and ISP providers with many tenants on shared infrastructure; AWS/cloud enrichment is an extension (Phase G4), not the starting market.

## Sequencing against the main roadmap

- **Prerequisite for G1–G3:** main Phase 3 (Mail Guard) complete (done 2026-11-15). The owner waived waiting for the first YoMail real-system run before coding; the G3 demo still needs real mail/tenant data.
- **G4 depends on** main Phase 7.3 (vulnerability scanning integration) for CVE nodes; its AWS steps are independent of Phase 7 but should not start before G2 is gated.
- **G5 depends on** main Phase 9.1–9.2 (authorized context/redaction and AI provider adapters).
- Main Phases 4–10 continue to take priority over G4–G5 when they conflict; G1–G3 may be interleaved after their prerequisite is met.

## Phase G1 — Graph foundation (8 steps)

- [x] **G1.1 — Graph schema ও migrations.** Create the `graph` schema with `graph_nodes` (id, OrganizationId, type, natural key, properties JSONB, timestamps) and `graph_edges` (id, OrganizationId, type, from/to node ids, aggregate fields `count`/`firstSeen`/`lastSeen`, properties JSONB). Unique natural-key constraints per organization and type. Extend the existing RLS organization policy migration to cover both tables and update `deploy/postgres-runtime-grants.sql`. Indexes for (OrganizationId, type) and both edge endpoints.
  Evidence (2026-11-15): Migration `AddRiskMapGraph` creates `graph.graph_nodes`, `graph.graph_edges` and `graph.graph_state` with unique natural keys, type/recency and both endpoint indexes, RLS `organization_scope` on all three and runtime grants. `GraphPostgresTests` migrates PostgreSQL 16 and proves the runtime role sees nothing without an organization, only its organization with one, and cannot insert another organization's row.
- [x] **G1.2 — Node/edge type registry.** Define the stable type catalog as code-level contracts: node types `Tenant`, `Workspace`, `Server`, `IpAddress`, `Port`, `Service`, `Domain`, `Mailbox`, `Site`, `SipTrunk`, `AttackerIp` (CVE/cloud types reserved for G4); edge types `hosted_on`, `exposed_on`, `runs`, `owned_by`, `sends_via_ip`, `resolves_to`, `attacked_by`, `logged_in_from`. Document required properties per type. Reject unknown types at write time; renames are migrations, not silent changes.
  Evidence (2026-11-15): `Kella.Core.Graph.GraphTypes` holds the node and edge catalog, required properties and allowed endpoint pairs. Writes go through `GraphWriter`, which rejects unknown types, wrong endpoints and missing properties (`Registry_rejects_unknown_types_wrong_endpoints_and_missing_properties`).
- [x] **G1.3 — Graph projector worker.** Add a graph consumer that reads the existing NATS subjects (facts, normalized events, findings) and idempotently upserts nodes/edges. Servers, IPs, detected services, Postfix bind/sending IPs, domains and mailboxes from Mail Guard, tenant/workspace ownership from existing tables. Duplicate delivery and replay must not inflate aggregates (use event receipt identity). Honor the per-organization feature flag: flag off = no graph writes.
  Evidence (2026-11-15): `GraphEventProjector` runs in the rule engine for each event receipt and commits in the same SaveChanges that marks the event processed, so duplicate delivery and replay cannot inflate aggregates; a concurrent insert conflict re-reads and retries. This replaces a second NATS consumer. Inventory (servers, public/bind/confirmed sending IPs, detected services, mailboxes, domains, sites, trunks, customer and workspace ownership) comes from `GraphInventory`. With the flag off nothing is written. Tested in-process and through the agent API, where the same event sent twice plus one more gives count 2.
- [x] **G1.4 — Aggregation rules ও attacker edges.** Project SSH/mail/SIP attack findings into `attacked_by` edges with bounded cardinality: cap attacker nodes per organization (default 10,000) with LRU eviction of stale attackers past TTL; update `count`/`lastSeen` instead of inserting new edges. Tests prove 10,000 raw events become one edge.
  Evidence (2026-11-15): SSH, RDP, mail and SIP authentication failures become one `attacked_by` edge per target and attacker with count, first and last seen; successful mail logins become `logged_in_from`. 10,000 SSH failures give one edge with count 10,000. At `Kella:Graph:MaxAttackers` (default 10,000) the least recently seen attacker older than the TTL is evicted; if none is stale the write is refused and recorded.
- [x] **G1.5 — Backfill ও reconciliation.** One-shot authorized backfill builds the graph from current inventory tables for an organization when the flag turns on. A periodic reconciliation job repairs drift (missing/orphan nodes, edges pointing at deleted assets) and removes graph data for disabled organizations. Backfill and reconciliation are audited.
  Evidence (2026-11-15): Enabling the Risk Map backfills immediately; `GraphMaintenanceService` reconciles every ten minutes, repairs missing and orphaned rows and purges graph data of disabled organizations. Backfill, changes and purges are audited (`graph.backfilled`, `graph.reconciled`, `graph.purged`). A second reconciliation of unchanged data changes nothing.
- [x] **G1.6 — Lifecycle ও deletion.** Server/tenant/mailbox deletion or disable propagates to the graph (node marked removed or deleted, incident references preserved). Define and test orphan-edge cleanup and the rule for stale nodes (`lastSeen` TTL per type).
  Evidence (2026-11-15): Deleted or disabled inventory keeps its node with `RemovedAt` for incident history and loses its relationships, including telemetry pointing at it; re-enabling restores it. Telemetry TTLs: `attacked_by` 30 days, `logged_in_from` 90 days (configurable); telemetry nodes without relationships are deleted. Covered by `Lifecycle_marks_removed_inventory_and_expires_stale_telemetry`.
- [x] **G1.7 — Feature flag, authorization ও limits.** Per-organization `GraphEnabled` flag manageable by Owner/Admin and auditable. All graph reads enforce existing role and restricted-viewer scopes (a workspace/customer-restricted Viewer sees only their subgraph). Per-organization node/edge count limits with explicit "limit reached" reporting instead of silent drops.
  Evidence (2026-11-15): `PUT /api/settings/graph` (Owner/Admin, audited) sets the per-organization flag; reads return 409 while it is off. Restricted viewers start only from their own nodes and walk only relationships owned by their customer or workspace; graph status counts are not shown to them. Node and edge limits (`Kella:Graph:MaxNodes`, `MaxEdges`) record a reason in graph status instead of dropping silently.
- [x] **G1.8 — Traversal query layer.** Implement the shared traversal functions (recursive CTEs) with hard caps: max depth 6, max visited rows 50,000, statement timeout. Expose as internal query services with unit/integration tests on fixture graphs, including cycle safety and cross-organization isolation proof (two orgs, same IPs, no leakage).
  Evidence (2026-11-15): `GraphQueryService.TraverseAsync` walks both directions with depth capped at 6, at most 50,000 visited rows (marked truncated) and a 5-second per-query limit, keeping a visited set so cycles end. Tests cover depth limits, a cycle through a shared IP and attacker, truncation, restricted scope and two organizations with identical IPs and mailboxes without leakage, on the in-memory provider and on PostgreSQL. API: `GET /api/graph/status`, `/api/graph/nodes`, `/api/graph/nodes/{id}/neighborhood`.

**Coding gate:** With the flag on, fixture facts/events produce a correct, bounded, organization-isolated graph that survives replay, restart and backfill; with the flag off, Kella behaves exactly as before.

## Phase G2 — Deterministic analysis (8 steps)

- [ ] **G2.1 — Blast radius query.** From any node (mailbox, server, IP, service), return all affected tenants/assets within capped depth, with the path kept as evidence. Must answer "this mailbox's sending IP serves N other tenants" on Mail Guard data.
- [ ] **G2.2 — Exposure query.** List internet-reachable services per organization from collected facts (listening ports, bind addresses, detected services), each with server, version and owning tenant context. Unknown exposure is reported as unknown, never as safe.
- [ ] **G2.3 — Shared-resource risk.** Rank shared IPs/servers by tenant count and recent incident/attack history. Output feeds the "1 of 412 tenants affected; shared IP still clean" incident line in the existing incident detail.
- [ ] **G2.4 — Campaign correlation.** Detect one attacker entity hitting multiple tenants/guards within a window using `attacked_by` edges. Emit a correlation finding through the existing rule→finding→incident pipeline, grouping the related incidents; respect existing playbook/approval policy for any resulting action. No new action types.
- [ ] **G2.5 — Risk scoring.** Deterministic, documented per-tenant and per-server score: exposure × shared blast radius × recent attack activity (+ vulnerability weight reserved for G4). Stable between runs on identical data; score changes are explainable by listing contributing edges.
- [ ] **G2.6 — Combination rules.** Pattern rules over the graph for known dangerous combinations (e.g. SIP trunk with international dialing + exposed 5060 + recent auth failures), emitting findings with the matched subgraph as evidence. Rules are configurable per scope like existing rules and default to alert-only.
- [ ] **G2.7 — Query performance ও caching.** Materialize expensive rollups (exposure list, risk scores, shared-resource ranks) on a schedule with freshness timestamps shown to the user. Per-organization query budget; measure and record query latency on a 50k-node fixture (target: interactive queries p95 under 2 seconds).
- [ ] **G2.8 — Graph API.** `/api/graph/*` endpoints for subgraph fetch, blast radius, exposure, campaigns, risk ranks — organization-scoped, restricted-viewer-aware, paginated and capped. Restricted-role PostgreSQL integration tests for authorization, isolation and caps.

**Coding gate:** On fixture and backfilled real-shape data, the five analysis outputs (blast radius, exposure, shared risk, campaign, score) are correct, reproducible, authorized and within performance budget, and campaign findings flow into normal incidents.

## Phase G3 — Risk Map UI (8 steps)

- [ ] **G3.1 — Risk Map screen.** New dashboard tab (flag-gated) rendering the organization subgraph with type-based styling, zoom/pan, and server/tenant/IP focus modes. Large graphs load progressively by neighborhood, never the whole graph at once.
- [ ] **G3.2 — Blast radius interaction.** Clicking a node highlights its blast radius (affected tenants red), with a side panel listing affected assets and the evidence path. This is the demo centerpiece: compromised mailbox → shared IP → N tenants at risk.
- [ ] **G3.3 — Exposure ও top-risk panels.** Panels for internet-exposed services and top-risk tenants/servers with freshness timestamps, linking into the focused graph view.
- [ ] **G3.4 — Incident integration.** Campaign/combination findings open from incidents into the Risk Map with the matched subgraph highlighted; incident detail shows the tenant-impact line from G2.3. Existing approval/release workflows unchanged.
- [ ] **G3.5 — Search ও filters.** Search by tenant, domain, mailbox, IP, server; filter by node type, risk level, attack recency. Restricted viewers see only their scope with no count leakage about the rest.
- [ ] **G3.6 — Evidence drill-down.** Edge/node detail shows aggregates and links to underlying events, findings and audit entries through existing authorized endpoints. The graph never shows evidence the role could not read elsewhere.
- [ ] **G3.7 — Report inputs.** Expose risk scores, exposure lists and blast-radius summaries as deterministic report queries for main Phase 9.5 reports, clearly separated from AI narrative.
- [ ] **G3.8 — UI integration tests.** Fixture-driven UI/integration coverage: empty graph, flag off, restricted viewer, 10k-node organization render budget, and the demo scenario end to end.

**Coding gate:** The mailbox-compromise demo runs end to end on a real-shape fixture: incident appears, Risk Map highlights affected tenants, evidence links resolve, restricted access verified. (Record a demo video at this gate.)

## Phase G4 — Vulnerability ও cloud enrichment (8 steps)

- [ ] **G4.1 — CVE nodes.** Project main Phase 7.3 scanner findings into `Vulnerability` nodes and `has_vuln` edges with severity, fix version and scanner source. Deduplicate per package/service; scanner unavailability is visible, never "no vulnerabilities".
- [ ] **G4.2 — Reachability prioritization.** The "500 → 3" query: vulnerabilities ranked by internet reachability × affected tenants × severity, each with its path as evidence. Add the vulnerability weight into the G2.5 risk score.
- [ ] **G4.3 — Remediation tracking.** Prioritized remediation list with state (open/acknowledged/fixed-verified) where a later scan or fact update verifies the fix and updates the graph and score. No automatic patching actions in this phase.
- [ ] **G4.4 — AWS read-only connector.** Organization-configurable AWS credentials (read-only role, encrypted like existing secrets) collecting EC2 instances, security groups, load balancers, elastic IPs and IAM role summaries on a schedule, with quota/failure handling and per-call audit. Contract-tested with fixtures; no mutations ever.
- [ ] **G4.5 — Cloud graph projection.** New node/edge types (`CloudInstance`, `SecurityGroup`, `LoadBalancer`, `IamRole`; `allows_ingress`, `routes_to`, `assumes`) projected into the same per-organization graph, linked to agent-reported servers by instance identity where the agent runs on EC2.
- [ ] **G4.6 — Cloud exposure rules.** Deterministic findings for open-to-world security groups on sensitive ports, load balancers exposing vulnerable services and over-broad IAM roles — alert-only, through the existing finding pipeline.
- [ ] **G4.7 — Hybrid view.** Risk Map and exposure/blast-radius queries span VPS + cloud nodes seamlessly; per-source freshness shown; connector failure degrades to last-known data marked stale.
- [ ] **G4.8 — Enrichment integration tests.** Fixtures covering scanner + AWS + agent data on one organization: prioritization, hybrid blast radius, connector failure and isolation all verified.

**Coding gate:** With scanner and AWS fixtures, prioritized vulnerabilities and cloud exposure appear in the same graph, queries and score, with sources and freshness accurately labeled.

## Phase G5 — AI layer (8 steps)

- [ ] **G5.1 — Query template catalog.** 10–15 parameterized, documented templates (blast radius of X, riskiest tenants, what breaks if server Y dies, campaign summary, exposure of tenant Z…). Templates are the ONLY graph access AI gets; parameters are validated against the organization's own entities.
- [ ] **G5.2 — Question routing.** Bangla/English natural-language question → template selection + parameter fill via the Phase 9.2 provider adapters. Unmatched questions get an honest "I can't answer that yet" with the template list; nothing falls through to free-form query generation.
- [ ] **G5.3 — Subgraph context.** Reuse Phase 9.1 authorized context/redaction to hand AI only the result subgraph (bounded node/edge count), never credentials, message content or other organizations' data. Context budget tests.
- [ ] **G5.4 — Path explanation.** Clearly-labelled AI explanation of an attack path or risk score in Bangla/English with confidence and evidence references, rendered beside (never replacing) the deterministic output, with the existing failed/unsupported handling from Phase 9.
- [ ] **G5.5 — Remediation drafts.** AI-drafted remediation suggestions referencing the matched subgraph, always marked as suggestions; any execution goes through existing manual/approval action flows. AI output can never create, approve or execute an action.
- [ ] **G5.6 — Anomaly flags.** Optional scheduled AI review of unusual graph combinations producing "needs human review" flags with the subgraph attached — distinct from rule findings, excluded from scores, and off by default.
- [ ] **G5.7 — Report narrative.** AI narrative sections for graph/risk reports through the main Phase 9.7 pipeline, with factual tables always generated even when AI is disabled or failing.
- [ ] **G5.8 — AI integration tests.** Test providers verify routing accuracy on a bilingual question set, authorization of every template call, redaction, provider outage degradation and the no-action guarantee.

**Coding gate:** With test providers, bilingual questions resolve to authorized templates with correct deterministic results and labelled AI text; disabling AI leaves every Phase G1–G4 capability intact.

## Real-system verification (user-run, tracked like the main register)

| Scenario | Status | Evidence |
|---|---|---|
| Graph backfill + projection on the real YoMail server | Pending user test | — |
| Blast radius on a real shared sending IP (piiscenter + meghlycloud tenants) | Pending user test | — |
| Campaign correlation during a real brute-force wave | Pending user test | — |
| Demo video recorded against real data (G3 gate) | Pending | — |
| AWS connector against a real read-only role | Pending user test | — |

## Explicitly out of scope

Active scanning/exploitation of customer systems, auto-remediation of vulnerabilities, a general-purpose graph database service, free-form AI-generated queries, cross-organization data sharing (threat-intel network effects are a future, opt-in design), Azure/GCP connectors (after AWS proves out), and any billing/packaging work (excluded in the main roadmap).
