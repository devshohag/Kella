# Live Guard fixes — local verification

Scope: dense Risk Map, explicit Linux Docker mail logs, package-update timeout/retry, Meghly Voice transport and Gemini credential-storage readiness. See [configuration and limits](../LIVE-GUARD-INTEGRATIONS.md).

## Web

- `npm run build`, `npm run lint`, `npm test`: passed (7 unit tests).
- A 10,000-node unit fixture preserves omitted member identities and aggregate attack counts with bounded drawing density.
- `node web/tests/risk-map.browser.mjs`: passed in headless Chrome with 2,000 attack sources. Verified bounded SVG nodes/labels, group paging/search, member focus navigation and no runtime exceptions. Local screenshot: `out/risk-map-browser/dense-map.png`.
- `node web/tests/mail-security.browser.mjs`: passed. Existing overview, quarantine/detail, release approval confirmation, policy rejection, pagination, scoped export/navigation, Viewer restrictions, mobile and failure states remain covered.

## Agent

- Native Windows `gofmt -l .`, `go vet ./...`, `go test ./...`: passed, including native metrics/Event Log and foreground enrollment integration. The existing socket/Event Log checks required execution outside the restricted sandbox.
- Linux collector/agent test binaries ran in network-disabled containers: four Docker-mail tests passed, including TTY/multiplexed frames, payload limits, exact container-name matching, normalization, checkpoint failure/replay, identical timestamp occurrences and staged stateful parsing.
- Current Linux agent compilation passed. Mail source collection is opt-in; tests do not establish live Docker log retention or the workload/resource budget of an operator's configured sources.

## Backend

- Final Release build with warnings as errors passed (zero warnings/errors).
- Provider HTTP fixtures validate the real Meghly request contract, stable idempotency, recipient organization/severity restrictions, malformed/oversized acknowledgements and explicit refusal. They do not dial real phones.
- Complete final suite: **219 passed, 0 failed, 0 skipped**, in 9.16 minutes. Command: `dotnet test -c Release --no-build --settings ../out/mail-filter-serial.runsettings --logger "console;verbosity=normal"`, with `KELLA_TEST_MAIL_IMAGE=kella-mail-filter-fixture:local`. Local log: `out/live-fixes-final-tests.log`.
- Includes real PostgreSQL/JetStream, scoped mail-filter control workflow and real Postfix/Dovecot detection/containment/restart replay. The base Linux mail fixture's RSS assertion passed below 50 MiB; this does not measure a Docker-mail-enabled production workload.

## Live boundary

No central/agent update, mail-system mutation, real Meghly call or Gemini inference was performed on the operator's servers by these tests. SMTP/containment integration operates only on disposable local fixtures. Preserve the existing central Data Protection mount and agent state/configuration during the separately required signed update. Mail-filter verdict/quarantine statistics still require the generic filter bridge; the Docker log adapter supplies recognized authentication/send events, not invented filter verdicts.
