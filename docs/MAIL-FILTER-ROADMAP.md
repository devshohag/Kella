# Generic mail filter workflow — 3 phases / 12 steps

Separately approved extension to the main functional roadmap. Contract and boundaries: [MAIL-FILTER-INTEGRATION.md](MAIL-FILTER-INTEGRATION.md). Checkboxes mean implemented code/local automated coverage, not production acceptance.

## Phase 1 — Connection and monitoring

- [x] 1. Provider-neutral authenticated bounded HTTP adapter and opt-in configuration.
- [x] 2. Health/capabilities, stale status and controls-disabled reporting.
- [x] 3. Metadata-only verdict/score/reasons, disk queue then atomic cursor, stable replay IDs and ingestion deduplication.
- [x] 4. Incoming recipient/outgoing sender asset attribution and scoped ownership.

Evidence: `agent/internal/mailfilter/client_test.go`, `agent/internal/agent/mail_filter_test.go`, `backend/tests/Kella.Tests/MailFilterTests.cs`.

## Phase 2 — Dashboard and alerts

- [x] 5. Verdict/category statistics and UTC hourly activity with explicit range/sampling limits.
- [x] 6. Paginated verdict list/detail with score, reasons and associated controls.
- [x] 7. Filter failure/recovery and unusual-volume rules through existing incident/alert pipeline.
- [x] 8. Customer-scoped CSV and filter health in operational reporting.

Evidence: `MailFilterRules.cs`, `MailFilterEndpoints.cs`, `web/src/pages/MailSecurity.tsx`, isolation/CSV and rule tests in `MailFilterTests.cs`.

## Phase 3 — Quarantine and controls

- [x] 9. Latest held-recipient metadata list/detail and current provider lookup before release.
- [x] 10. Admin approval/confirmation, exact recipient/revision release, signed expiring command and audit.
- [x] 11. Version-pinned threshold policy through approval/audit, stale/unsupported refusal and provider confirmation.
- [x] 12. Actual compiled Go agent → generic HTTP provider → Kella ingestion/approval/command/acknowledgement → observed release/policy integration tests.

Evidence: `MailFilterControl.cs`, signed runner hook, `MailFilterNativeAgentTests.cs` and Go provider tests. Fixture provider is not a vendor mail server. Production bridge implementation and real-server tests remain separate.

## Completed local verification — 2026-11-23

2026-12-05 repair: UTF-16/exact-value validation, unresolved same-time revisions, and scope-preserving action history across revisions are implemented and regression-tested. Complete backend suite: 222 passed; Go and web checks plus the expanded Chrome workflow passed. [Current repair evidence and live boundaries](GUARD-REPAIR-2026-12-05.md).

- Backend Release build with warnings as errors: zero warnings/errors. Full suite: **216 passed, zero failed/skipped**, including PostgreSQL ownership/performance, NATS durability, existing real Postfix/Dovecot regression and new native-agent filter workflows. Final full run used serialized test collections to avoid competing database/fixture load.
- Mail regression fixture used the existing Postfix/Dovecot image with the freshly cross-compiled current Linux agent; no vendor filter was substituted for the generic contract fixture.
- Go: formatting clean, `go vet ./...`, `go test ./...`, Linux amd64 cross-build passed; native Windows agent executes the new filter workflow in the backend test.
- Web: production build, lint, all **6 unit tests**, and the Chrome mail-security workflow passed. Browser checks cover approval confirmation, scoped reporting/navigation, restricted Viewer behavior, narrow viewport overflow and API failure rendering.
- No new package dependencies or database migrations. The integration guide records configuration, contract limits, provider responsibilities and production verification boundaries.
