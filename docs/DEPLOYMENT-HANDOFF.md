# Kella deployment handoff

The release directory contains `release.json`, `release.sig`, `SHA256SUMS`, Linux amd64 and arm64 executables, a Windows amd64 executable, installers, update utilities, Kubernetes manifests and the operator documentation. A full bundle also contains the central image archive and central configuration templates. Verify the bundle before loading images or running installers. [Operator guide](OPERATOR-GUIDE.md)

## Migration order

1. Back up the database and test restoring it into a separate target.
2. Run the one-shot migration job from the new API image. Phase 9 adds `incident_analysis_jobs` and `report_summary_deliveries` with organization-scoped policies.
3. Apply the current runtime grants, then bring up the API and Worker. Review the database roles, published ports and health status.
4. Provide new application secrets using the environment templates. Transfer the release public key independently. Retain the previous signed bundle and the backup until the controlled test passes.

## Real-system test checklist

- [ ] Deploy the central stack on the selected host. Open the HTTPS dashboard, create the organization, set up TOTP, and confirm adjacent applications still respond.
- [ ] Verify the signed agent bundle. Enroll a test Linux server, confirm its expected capabilities, and check upload recovery after a short, controlled outage.
- [ ] On the mail test server, check Postfix/Dovecot source detection, mailbox ownership, evidence and a controlled hold/release with test messages. Verify the existing mail flow.
- [ ] On the test PBX or a nonproduction trunk, check SIP and call telemetry, incident evidence, approval, rollback and call continuity.
- [ ] Exercise a test web site and any configured database, Docker, Kubernetes or scanner sources. Verify unavailable capabilities and the configured approval scope.
- [ ] Check SMTP, Telegram, WhatsApp and Twilio with operator-controlled recipients and real provider configuration.
- [ ] Enable the chosen AI provider with a test key, confirm evidence references and verify scoped report downloads. Try a factual summary while AI is unavailable.
- [ ] Run a database restore drill, verify the release rollback path in a controlled deployment, and reconcile pending commands before restarting enforcement.
- [ ] Complete the Windows administrator-run verification if Windows is in scope. Record the result in the real-system verification register.

## Known verification limits

- Windows elevated work for Phase 6.2, 6.7 and 6.8 remains pending until `agent/fixtures/windows/verify-windows.ps1` produces a passing `agent/.dev/windows-verify.log`. The release includes a Windows binary and installer. The elevated service, WFP and update smoke checks need a Windows administrator test.
- The AWS connector and Spamhaus DQS paths use test fixtures in development. Real account credentials and provider access need operator verification.
- Hosted AI, SMTP relay, Telegram, WhatsApp, Twilio and public TLS were designed for operator configuration. Provider fixtures and controlled local delivery establish the code path.
- The central template targets one host. Retain separate backups for TLS, metrics, JetStream, secrets and each agent's local queue if the deployment needs those recovered.

Record production results in the [real-system verification register](ROADMAP.md#real-system-verification-user-run-after-coding-completion). Local verification is recorded in [Phase 10 evidence](evidence/PHASE-10.md). Release verification uses a trusted signing key from the organization. Disposable fixture keys are for local engineering tests.
