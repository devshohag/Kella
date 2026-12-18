# Kella Lite launch quality gates

Goal: no launch that earns bad reviews we could have prevented. Every gate
below must be green — or explicitly waived by the owner in writing — before
the AppSumo listing goes live. "Works in simulation" is not green.

**Feature freeze (2026-12-18, external review):** no new features after the
proof/positioning round (second-location confirmation, UptimeRobot import,
email verification). The remaining work is proof, not features. Positioning
is "fail2ban + monitoring — attacks blocked automatically"; uptime is
secondary and we never claim a multi-region check network we do not run.

## Gate 1 — Real-server proof (the review killer)
- [ ] One-command install verified on real VPS: Ubuntu 24.04, Debian 12,
      AlmaLinux 9, CloudLinux 8/9 with cPanel (CageFS/LVE on).
- [ ] Real SSH brute-force from a second host is auto-blocked; one-tap
      unblock works; allowlisted IP is never blocked. `actions.dryRun`
      confirmed OFF in production config before claiming auto-block.
- [ ] Failed systemd service, Docker container-down, keyword monitor,
      heartbeat miss, SSL/domain expiry and blacklist listing each produced
      a real alert on Telegram + email + Slack.
- [ ] Legacy CentOS 7 / CloudLinux 7 installs monitor-only with the
      dashboard pill visible (no silent half-protection).
- [ ] Agent upgrade + uninstall leave the server clean (no orphan nft rules).

## Gate 2 — Beta cohort before public sale
- [ ] 20–50 beta users from own customers/community, free, feedback-only
      (never in exchange for reviews — AppSumo policy).
- [ ] At least 10 beta servers running 14+ days with zero false blocks.
- [ ] Every beta bug fixed or documented in FAQ before listing.
- [ ] Support inbox tested end-to-end; first-response target < 24h during
      launch (contract: respond ≤ 4 days, resolve ≤ 14 days).

## Gate 3 — Money path rehearsal
- [ ] Real AppSumo Partner Portal test webhook verified; signature form
      tightened to the one real construction.
- [ ] OAuth purchase → activate → upgrade → downgrade → deactivate/refund →
      reactivate rehearsed with a real test license.
- [ ] Regular direct prices ($149/$399/$649) actually charged after launch,
      so the lifetime-discount anchor stays honest.
- [ ] Partner Portal account ready: registered company/entity, payout method
      and tax forms complete (plan notes Meghly is not registered yet).
- [ ] Cash-flow plan accepts AppSumo payout ~3 months after sale; the deal
      is not treated as quick income.

## Gate 4 — Honest-claims audit (landing, listing, video, emails)
- [ ] No customer counts, ratings or testimonials we cannot prove.
- [ ] "36 DNS blacklists" matches production resolver answers (refused
      sources shown as refused, never as clean).
- [ ] Alert channels claimed = channels test-sent live (incl. Teams,
      Google Chat, PagerDuty, Opsgenie presets).
- [ ] AI claims say BYOK every time; no "AI-powered protection" wording —
      blocking is deterministic, AI only explains.
- [ ] Supported-OS list matches the installer matrix exactly; legacy
      monitor-only and unsupported (Alpine/Arch/FreeBSD/Windows) stated.
- [ ] Single check location disclosed in comparison/FAQ (false-alert
      confirm re-check described, multi-location not implied). Claim
      two-location confirmation only after the secondary checker is deployed
      in a second region and a real down incident shows both locations.
- [ ] "36 DNS blacklists" verified from the production resolver (not a dev
      sandbox): refused sources counted and shown as refused.
- [ ] UptimeRobot import tested with a real account key; ping-monitor
      limitation stated wherever import is claimed.
- [ ] Direct-signup email verification live end-to-end (real SMTP, link
      opens, enrollment unlocks); AppSumo signup unaffected.

## Gate 5 — Kill-switches and rollback
- [ ] AI can be disabled per-org and globally (edition/config) without
      affecting protection; provider outage degrades to plain reports.
- [ ] MCP token revoke works instantly; MCP is read-only by construction.
- [ ] Bad agent release: signed bundle rollback path tested; installer
      refuses tampered bundles.
- [ ] Incident false-positive storm: maintenance window + pause verified;
      support macro ready with unblock steps.
- [ ] Database backup + restore rehearsed on the production stack;
      migrations + runtime grants applied and checked.

## Gate 6 — Review-risk checklist (first 30 days)
- [ ] Demo video shows a real attack blocked + alert arriving (no mock).
- [ ] Onboarding email sequence live (install → test alert → monitors →
      first weekly report → honest review ask, no incentive).
- [ ] Known-limitations page public (check locations, RBL count, legacy).
- [ ] Daily check: new reviews answered within 24h, refunds processed
      without argument inside the 60-day window.
- [ ] Status page for Kella itself, so our downtime is visible and owned.

## Reviewer gates (external review, 2026-12-18 — all must pass, in order)
1. [ ] Feature freeze held; headline everywhere is auto-block, not uptime.
2. [ ] Gate 1 on 2–3 real VPS: real SSH attack auto-blocked + unblock.
3. [ ] Beta cohort 20–50 users, 14+ days, zero false blocks (feedback only).
4. [ ] L11 closed with the real Partner Portal (webhook signature form
       verified, OAuth rehearsal done).
5. [ ] Legal review of privacy/terms; company/payment/tax ready.
6. [ ] Monitor-worker load test on the staging compose stack (not
       in-memory, not agent events only): new tier limits mean up to
       43,200 checks/day per Tier-1 org (30 monitors x 1 min). Run at
       least 500 orgs x 30 monitors x 1 min sustained; measure CPU, DB
       row growth and retention cleanup. Lifetime cost math in
       KELLA-LITE-APPSUMO.md §4 must be verified before listing — if
       per-check rows are too heavy, downsample history first.
7. [ ] Demo video shows a real attack being blocked (no mock).
8. [ ] CVE Watch does not waive any gate above: real-VPS proof must include
       a software snapshot arriving and a CVE match alerting/resolving on
       update, with product-level matches never marketed as exact.

## Explicitly deferred (do not promise at launch)
Global multi-region check network (second-location confirmation exists in
code but is an operator deployment, not a marketed network), phone/SMS/
WhatsApp alerts, Windows agent, mail/voice guards, AI actions of any kind,
custom-domain status pages beyond Tier 3 white-label as listed.
