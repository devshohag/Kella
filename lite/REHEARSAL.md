# Kella Lite end-to-end rehearsal (L11) — simulated, 2026-12-17

Script: `lite/rehearsal.py` — mocks AppSumo OAuth locally, drives the real
API (Lite edition, in-memory store, DevOrg off). Run instructions in its
docstring. Result: **21/22 checks passed.**

| Step | Result |
|---|---|
| Test webhook → 200 `success:true` | PASS |
| Bad signature rejected (401) | PASS |
| purchase → activate (tier 2) webhooks | PASS |
| Replayed webhook idempotent | PASS |
| OAuth callback → signup redirect | **FAIL in sandbox** — the sandbox network policy blocks the API process from reaching the local mock AppSumo server, so the exchange fails and the buyer is redirected to `/login?appsumo=failed`. This run found a real bug: the OAuth client threw on network failure (500); fixed in Phase D to fail gracefully. The exchange itself was mock-tested in Phase C (4/4) and still needs the real portal. |
| Card-free signup attaches license | PASS (201) |
| First login forces TOTP; setup + enable | PASS |
| Plan shows tier 2 (10 servers/30 monitors/30d) | PASS |
| Enrollment key + agent enroll | PASS |
| 30 SSH-failure events → incident created | PASS (`ssh.bruteforce`) |
| Webhook alert channel create + test-send | PASS (test delivery to example.com returned 502 as expected; pipeline unaffected) |
| Upgrade webhook → tier 3 limits | PASS |
| Deactivate (refund) → dashboard read-only 403 `license_inactive` | PASS |
| Agent events still accepted during 7-day grace | PASS |
| Reactivate → dashboard writes restored | PASS |

Not covered here: real agent binary on a real VPS, Telegram delivery,
auto-block on a real firewall, weekly report email, status page in a
browser, Postgres migrations/grants.

## Pending owner / real Partner Portal (blocks launch)
1. Partner Portal account; API key + OAuth client id/secret into server
   secrets only (`Kella__AppSumo__*`); redirect URI saved exactly.
2. Send the portal's **test webhook**; confirm signature construction
   (`timestamp.body` vs `timestamp+body` — both accepted today, tighten to
   the real one; see docs/decisions/OPEN_QUESTIONS.md).
3. Real OAuth activation from AppSumo → callback → signup → login.
4. Production deploy: separate Lite VPS/domain, migrations applied,
   `deploy/postgres-runtime-grants.sql` rerun, `KELLA_PROXY_SUBNET` matches
   the compose network, `Kella__Support__Emails__0` set, support email live.
5. Two test VPS: install agent, simulate SSH attack, confirm block +
   Telegram alert + one-tap unblock.
6. Load test re-run on staging stack (see LOAD-TEST.md).
7. Name/domain final (pricing decided $49/$119/$199), legal review of
   docs/PRIVACY.md + docs/TERMS.md, screenshots + 2-minute video.
