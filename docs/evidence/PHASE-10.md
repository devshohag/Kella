# Release verification

## Signing and lifecycle

- Signed fixture release `0.1.1-fixture` includes Linux amd64, Linux arm64 and Windows amd64 agents. The release key is disposable. The signing process keeps its private key outside the repository and the bundle.
- The image archive contains four matching `0.1.1-fixture` tags for the API, Worker, Web and operator. The local run assembled the API and Worker from the Release publish output and Web from the Vite build using their runtime base images. The operator was built with the Kubernetes Dockerfile.
- Full handoff verification checked the detached Ed25519 signature and every manifest checksum, including the image archive, installers, migration and maintenance scripts, configuration templates and user checklist.
- Linux verification checks the Ed25519 manifest, the binary and service file hashes, and the embedded version. Windows `VerifyRelease` passed for the signed amd64 artifact.
- A disposable Linux container exercised the installer, interrupted update recovery, emergency update disable, signed update, rollback and rejection of a modified binary. The service manager was controlled by the fixture. Host-native Windows service and firewall validation remains in the real-system checklist.

## Persistence and mail regression

- A loopback-only Compose deployment applied migrations, granted the restricted runtime role, and provisioned an organization through the owner CLI. The HTTPS gateway served the dashboard and API health endpoint, and owner sign-in reached TOTP setup through the restricted runtime connection. Only the gateway published host ports.
- The same deployment created upcoming event partitions, previewed scoped retention, wrote and checked a PostgreSQL backup, and restored it into an isolated database.
- PostgreSQL backup/restore and migration test passed from the last Phase 8 schema. It checked the stored event and pending receipt, the queued command linked to its action and the new Phase 9 schema after restoring.
- The native Postfix/Dovecot test passed. It checked real SMTP handling, agent checkpoint and queue replay after restart, and the Linux process RSS limit. It uses disposable messages and an isolated relay.
- In the Release regression run, the 60-message SMTP burst reached database ingest in 16.52 seconds. Agent restart and replay of 50 more messages took 27.29 seconds. Sample RSS was 16,096 KiB for the agent and 4,756 KiB for the Postfix master process.

## Native Linux and PBX checks

- On November 17, 2026 the signed Linux amd64 agent peaked at 15.63 MiB RSS, with average CPU use of 0.625% of four cores over the 30-second controlled workload. The fixture recorded five heartbeats and 117 SSH events.
- Asterisk 20.21.0 ran in a network-isolated container. The protected call was rejected while the guard entry existed. After recovery the call produced both CEL records. The loopback PJSIP fixture also recorded rejected and successful authentication for its test identity.
- A disposable K3s 1.32 cluster passed deployment and node inventory, namespace event watch, exact deployment pause and restore, and denial outside the permitted namespace.
- Trivy refreshed its published vulnerability database, scanned the public fixture image, and produced a report accepted by `TestTrivyNativeReportFixture`. The scanner container peaked at 94.76 MiB across 13 Docker memory samples.

## Regression results

- The .NET Release build passed with zero warnings or errors. All 207 backend tests passed, including the PostgreSQL and JetStream integrations and the notification, report delivery and AI provider fixtures.
- Go formatting, vet and native Windows tests passed. Linux vet and all seven Linux test packages passed. The elevated service and WFP installation checks remain owner-run.
- The web production build, lint and all five tests passed.

See the [deployment handoff](../DEPLOYMENT-HANDOFF.md) for the host checklist.
