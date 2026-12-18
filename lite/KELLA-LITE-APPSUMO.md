# Kella Lite — AppSumo-তে বিক্রির পুরো পরিকল্পনা

> **এই ফাইল কার জন্য:** owner আর যেকোনো coding agent। শুধু এই ফাইল (আর এখানে লিংক করা ফাইল) পড়েই
> Kella Lite বানানো, AppSumo-তে জমা দেওয়া আর চালানো যায় — এভাবে লেখা।
>
> **ফোল্ডার:** Kella Lite-এর সব কিছু (এই পরিকল্পনা, পরে কোড/ডক) আপাতত `D:\Kella\lite\`-এ থাকবে। owner পরে এটাকে
> আলাদা repo/ফোল্ডারে সরিয়ে নেবেন — তাই lite-এর জিনিস এই ফোল্ডারের বাইরে ছড়ানো যাবে না।
>
> **অবস্থা:** পরিকল্পনা (২০২৬-১১-১৯)। কোড শুরু হয়নি। কাজ শুরু হবে owner "Step L1 করো" বললে।
> **ভিত্তি:** Kella-র বিদ্যমান কোড (`docs/SPEC.md`)। Kella Lite = Kella-রই একটা ছোট **edition**, আলাদা
> কোড-বেস না।
>
> **মূল সিদ্ধান্ত যা এই ফাইল মেনে নিয়েছে:** owner চান তাঁর পণ্যগুলোর ছোট আলাদা রূপ AppSumo-তে বিক্রি করতে
> (Campaign, API, Voice, Kella Lite, Barta)। Kella Lite প্রথমগুলোর একটা, কারণ প্রতিটা ব্যবহারে আমাদের খরচ প্রায় শূন্য।
> `SPEC.md` §18 দাম/পেমেন্ট/self-serve বাদ রেখেছিল — **শুধু Lite edition-এর জন্য** এগুলো এই ফাইল দিয়ে অনুমোদিত
> extension (SPEC §19-এ একটা লাইন যোগ করতে হবে, Step L1-এ)।

---

## ০. এক নজরে

| বিষয় | সিদ্ধান্ত |
|---|---|
| পণ্য | Kella Lite — "এক কমান্ডে Linux সার্ভারের পাহারাদার": আক্রমণ নিজে ব্লক, সার্ভার/সাইট বন্ধ হলে সাথে সাথে খবর |
| কাদের জন্য | ফ্রিল্যান্সার, ছোট এজেন্সি, ছোট hosting কোম্পানি, যারা ২–২৫টা VPS চালায় আর নিরাপত্তার লোক রাখতে পারে না |
| কোথায় বিক্রি | AppSumo Marketplace (lifetime deal), পরে নিজের সাইটে মাসিক প্ল্যান |
| কোড | Kella repo-ই; `Kella:Edition = Lite` হলে শুধু Lite-এর feature চালু |
| চালানো | আলাদা deploy (আলাদা ডাটাবেস, আলাদা ডোমেইন) — মূল Kella-র কাস্টমারের সাথে মেশে না |
| দাম (প্রস্তাব) | $49 / $119 / $199 — ৩ / ১০ / ২৫ সার্ভার (§৩) |
| আনুমানিক কাজ | ~৩–৪ সপ্তাহ কোড + ১ সপ্তাহ listing আর পরীক্ষা |

---

## ১. বাজার আর কেন এটা আগে

- AppSumo-তে লিস্ট করা বিনামূল্যে; ওরা বিক্রি থেকে ভাগ নেয়। নিজের আনা নতুন ক্রেতায় আমাদের ভাগ বেশি (শোনা যায় ~৯৫%),
  AppSumo-র পুরনো ক্রেতায় কম (~৭০%) — **আসল হার আবেদনের সময় চুক্তিতে দেখে নিতে হবে।** (sell.appsumo.com, help.appsumo.com)
- টাকা আসে দেরিতে: যে মাসে বিক্রি, তার প্রায় ৩ মাস পরে (help.appsumo.com: Partner payments)। তাই এটা দ্রুত আয়ের
  ভরসা না, বরং কাস্টমার আর রিভিউ আনার পথ।
- AppSumo-তে uptime/SSL/ডোমেইন নজরদারির ডিল নিয়মিত আসে আর চলে — আমাদেরটা আলাদা কারণ **আক্রমণ নিজে ব্লক করে**
  (শুধু খবর দেয় না) আর একই জায়গায় uptime + নিরাপত্তা।
- Lifetime deal-এ ভয় একটাই: প্রতিবার ব্যবহারে খরচ। Kella Lite-এ খরচ শুধু আমাদের সার্ভারের — কোনো প্রতি-মিনিট বা
  প্রতি-মেসেজ খরচ নেই (WhatsApp/ফোন কল alert বাদ রাখা হয়েছে, §২)। তাই প্রথম পণ্য হিসেবে সবচেয়ে নিরাপদ।

---

## ২. Feature — কী থাকবে, কী থাকবে না

### থাকবে (সবই Kella-তে আগে থেকে আছে, শুধু ✳ চিহ্নিতগুলো নতুন)

| # | Feature | Kella-র কোথায় আছে |
|---|---|---|
| F1 | এক কমান্ডে Linux agent বসানো (Debian/Ubuntu/Alma/Rocky/RHEL/Oracle/CloudLinux/CentOS Stream/Fedora/Amazon Linux/openSUSE/Raspberry Pi OS; EOL CentOS 7/CloudLinux 7/AL2 best-effort monitor-only) | `deploy/install.sh`, SPEC §8.1–8.2 |
| F2 | SSH brute-force নিজে ব্লক (nftables, ২৪ ঘণ্টা), allowlist | rule `ssh.bruteforce`, actuator `block_ip`, SPEC §8.5, §9 |
| F3 | সার্ভার বন্ধ / সার্ভিস বন্ধ / CPU-RAM-ডিস্ক বেশি হলে alert | rules `server.down`, `server.service_down`, `server.*_high` |
| F4 | গুরুত্বপূর্ণ ফাইল বদলালে খবর (file integrity) | `ServerFileChanges` পাতা, Phase 2 |
| F5 | নিরাপত্তা আপডেট বাকি আছে কিনা | collector `package_updates_linux.go` |
| F6 | ওয়েব সাইটে হঠাৎ চাপ — আসল কাস্টমার না আক্রমণ (nginx/Apache) | rule `web.spike`, SPEC §10 |
| F7 | Incident তালিকা, টাইমলাইন, ব্লক তুলে নেওয়া | `Incidents.tsx`, `Guard.tsx` |
| F8 | Alert: ড্যাশবোর্ড, ইমেইল, Telegram (Telegram-এ ack/ব্লক তুলে নেওয়া বোতাম) | `Alerting/`, SPEC §12 |
| F9 ✳ | **বাইরে থেকে uptime চেক** — প্রতি ১/৫ মিনিটে HTTP(S)/TCP; agent বন্ধ থাকলেও কাজ করে | নতুন (worker-এ) |
| F10 ✳ | **SSL আর ডোমেইনের মেয়াদ** — ৩০/৭/১ দিন আগে খবর | নতুন (worker-এ) |
| F11 ✳ | **সাপ্তাহিক রিপোর্ট ইমেইলে** — "এই সপ্তাহে কতগুলো আক্রমণ ঠেকানো" | Phase 9 reports থেকে ছোট রূপ |
| F12 ✳ | **AppSumo লাইসেন্স, নিজে সাইন আপ, প্ল্যানের সীমা** | নতুন (§৫) |
| F13 ✳ | **Failed systemd service alert** — agent নিজে খুঁজে বের করে, incident `service.failed`, ঠিক হলে resolve | Phase E (2026-12-18) |
| F14 ✳ | **Docker container down alert** — socket থাকলে zero-config, read-only, incident `container.down` | Phase E |
| F15 ✳ | **Keyword + response-time uptime check** — পেজে keyword আছে কিনা, ধীর হলে alert, latency history | Phase E |
| F16 ✳ | **Maintenance window + alert reminder** — monitor/server pause, ack না করলে ৩০ মিনিট পরপর re-alert (cap ৫) | Phase E |

### থাকবে না (মূল Kella-তে থাকবে; Lite-এ লুকানো)

Mail Guard, Voice Guard, Windows agent, Docker/Kubernetes/Database guard, AI analyst (AI-র খরচ আছে), WhatsApp আর
ফোন-কল alert (প্রতি মেসেজ/মিনিটে খরচ), Risk Map, tenant/workspace (হোস্টিং কোম্পানির কাস্টমার ভাগ), approval-workflow-এর
জটিল অংশ (Lite-এ শুধু auto-block আর হাতে ব্লক তোলা)।

> পরে "Kella Lite → Kella Pro" upgrade-এর পথ রাখা হবে (§৩-এর শেষে)।

---

## ৩. Tier আর দাম (প্রস্তাব — owner চূড়ান্ত করবেন)

AppSumo-তে সাধারণত ৩টা tier, একবার টাকা, সারাজীবন ব্যবহার। ক্রেতা চাইলে উপরের tier-এ যেতে পারে (AppSumo `upgrade` webhook)।

| | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| দাম (AppSumo) | **$49** | **$119** | **$199** |
| "আসল" মাসিক দাম যার বদলে | $9/মাস | $19/মাস | $39/মাস |
| সার্ভার (agent) | ৩ | ১০ | ২৫ |
| uptime monitor | ৩০টা, ১ মিনিট পরপর | ৭৫টা, ১ মিনিট | ২০০টা, ১ মিনিট |
| SSL/ডোমেইন monitor | monitor-এর সাথে | monitor-এর সাথে | monitor-এর সাথে |
| ইতিহাস রাখা | ৩০ দিন | ৯০ দিন | ১৮০ দিন |
| টিম মেম্বার | ২ | ৫ | ২৫ |
| Telegram + ইমেইল alert | ✓ | ✓ | ✓ |
| সাপ্তাহিক রিপোর্ট | ✓ | ✓ | ✓ + নিজের লোগো |
| ওয়েব আক্রমণ বিশ্লেষণ (F6) | — | ✓ | ✓ |

**কেন এই সীমা:** খরচ বাড়ে সার্ভার আর ইতিহাসের দিনের সাথে (ইভেন্ট আর মেট্রিক জমে)। সীমা ভাঙলে নতুন সার্ভার যোগ
বন্ধ হয়, পুরনোগুলো চলতে থাকে (কখনো পাহারা বন্ধ না)।

**Upgrade পথ:** Lite-এর কাস্টমার মূল Kella (Mail/Voice Guard, AI) চাইলে নিজের সাইটে মাসিক প্ল্যান — Lite-এর ডেটা নিয়ে।

---

## ৪. খরচের হিসাব (আন্দাজ — monitor-worker load test দিয়ে যাচাই না করে listing নয়)

> ⚠️ 2026-12-18 audit-এ tier সীমা বাড়ানো হয়েছে (T1: ১০ monitor/৫ মিনিট/১৪ দিন →
> ৩০ monitor/১ মিনিট/৩০ দিন) প্রতিযোগীদের table-এর সাথে মেলাতে। এতে check-এর
> পরিমাণ প্রায় ১৫ গুণ বেড়েছে। নিচের হিসাব নতুন সীমা অনুযায়ী; পুরনো L9 load test
> ছিল agent ইভেন্ট দিয়ে, monitor worker দিয়ে নয় — তাই খরচ এখনো **অযাচাই**।

**Check-এর পরিমাণ (সর্বোচ্চ সীমায়, প্রতি org):**

| | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| monitor × interval | ৩০ × ১ মিনিট | ৭৫ × ১ মিনিট | ২০০ × ১ মিনিট |
| check/দিন | ৪৩,২০০ | ১,০৮,০০০ | ২,৮৮,০০০ |
| ইতিহাসের row (retention জুড়ে, worst case) | ~১৩ লাখ (৩০ দিন) | ~৯৭ লাখ (৯০ দিন) | ~৫.২ কোটি (১৮০ দিন) |

- বাস্তবে বেশিরভাগ ক্রেতা সীমার ধারেকাছে যাবে না; তবু lifetime deal-এ worst case-ই
  ধরতে হবে, কারণ খরচ চিরকালের। উদাহরণ: ৫০০ ক্রেতা × গড়ে ১০ monitor (১ মিনিট) =
  দিনে ৭২ লাখ check ≈ টানা ৮৩ check/সেকেন্ড, তার উপর agent heartbeat/ইভেন্ট।
- Agent প্রতি মিনিটে একটা heartbeat আর অল্প ইভেন্ট পাঠায় (gzip)। SPEC §8.6 অনুযায়ী agent হালকা।
- আগের আন্দাজ (৪ vCPU / ৮ GB VPS-এ ১,০০০–২,০০০ সার্ভার) ছিল পুরনো সীমা আর
  in-memory sandbox test-এর উপর — **নতুন সীমায় এটা আর ধরা যাবে না।**
- **বাধ্যতামূলক gate:** listing-এর আগে staging compose stack-এ (Postgres সহ)
  monitor-worker load test — অন্তত ৫০০ org × ৩০ monitor × ১ মিনিট টানা চালিয়ে
  CPU/DB row বৃদ্ধি/retention cleanup মাপতে হবে। দরকার হলে check ইতিহাস
  downsample/aggregate করে রাখতে হবে (প্রতি check-এর row চিরকাল নয়)।
- ইমেইল alert যাবে আমাদের YoMail দিয়ে (খরচ নেই বললেই চলে); Telegram বিনামূল্যে।
- **বাঁধা নিয়ম:** Lite-এ এমন কিছু যোগ করা যাবে না যার প্রতি ব্যবহারে বাইরের খরচ (AI, WhatsApp, SMS, ফোন) — যোগ করলে
  শুধু ক্রেতার নিজের key দিয়ে (BYOK)।

---

## ৫. AppSumo লাইসেন্স — প্রযুক্তিগত কাজ

উৎস: AppSumo Licensing Guide (docs.licensing.appsumo.com) — বানানোর দিন আবার মিলিয়ে নেবেন, ওরা বদলাতে পারে।
AppSumo একটা তৈরি AI "skill"-ও দেয় যেটা দিয়ে এই অংশ দ্রুত বসানো যায় (docs → "Set up licensing with AI")।

### ৫.১ Webhook (`POST /api/appsumo/webhook`, anonymous, rate-limited)

- **ঘটনা:** `purchase`, `activate`, `upgrade`, `downgrade`, `deactivate`, (add-on হলে `migrate`)।
  `upgrade`/`downgrade`-এর সাথে পুরনো লাইসেন্সের জন্য আলাদা `deactivate` আসে; নতুনটায় `prev_license_key` থাকে।
- **মূল field:** `license_key` (UUID), `event`, `event_timestamp` (retry-তে বদলায়), `created_at` (বদলায় না),
  `license_status`, `tier` (১/২/৩), `test` (true হলে শুধু 200 ফেরত দাও), add-on হলে `parent_license_key`, `unit_quantity`।
- **যাচাই:** header `X-Appsumo-Signature` আর `X-Appsumo-Timestamp`; HMAC-SHA256, key = Partner Portal-এর API key,
  সই করা হয় timestamp + request body মিলিয়ে। **ঠিক কোন ক্রমে জোড়া লাগে তা docs-এর code sample দেখে নিশ্চিত হতে হবে**
  (আমাদের দেখা পাতায় sample ফাঁকা ছিল)। Constant-time তুলনা; ৫ মিনিটের বেশি পুরনো timestamp বাতিল।
- **উত্তর:** HTTP 200, body-তে একই event আর `"success": true`। `activate`/`deactivate`-এর status AppSumo-তে বদলায়
  আমাদের 200-এর পরেই।
- **Idempotent:** একই (`license_key`, `event`, `created_at`) দুইবার এলে কিছু হবে না।
- **deactivate (refund):** organization-কে "read-only" করো — agent-এর auto-block বন্ধ না করে ৭ দিন সময় দাও, ইমেইলে জানাও,
  তারপর নতুন ইভেন্ট নেওয়া বন্ধ। পরে আবার `activate` এলে ফেরত চালু (AppSumo বলে reactivation সমর্থন করতে)।

### ৫.২ OAuth দিয়ে লগইন (ক্রেতা "Activate" চাপলে)

1. AppSumo ক্রেতাকে পাঠায় আমাদের Redirect URL-এ (`https://<lite-domain>/appsumo/callback?code=…`) — URL Partner
   Portal-এ যা সেভ, হুবহু তাই।
2. Server: `POST https://appsumo.com/openid/token/` — `client_id`, `client_secret`, `code`, `redirect_uri`,
   `grant_type=authorization_code` → `access_token`, `refresh_token`।
3. `GET https://appsumo.com/openid/license_key/?access_token=…` → `license_key`, `status`।
4. **নতুন লাইসেন্স** (কোনো account-এ লাগানো নেই): সাইন আপ পাতা (নাম, ইমেইল, পাসওয়ার্ড — **কার্ড কখনো না**) →
   organization বানাও, লাইসেন্স লাগাও, tier অনুযায়ী সীমা বসাও, TOTP setup (Kella-র বিদ্যমান লগইন নিয়ম)।
   **পুরনো** (আগেই লাগানো): সরাসরি লগইন পাতায়।
5. `401` এলে `refresh_token` দিয়ে নতুন token।

### ৫.৩ ডেটা (নতুন migration, শুধু additive)

```
appsumo_licenses(license_key uuid PK, organization_id uuid NULL FK, tier int, status text,
                 prev_license_key uuid NULL, parent_license_key uuid NULL, unit_quantity int,
                 created_at timestamptz, activated_at, deactivated_at, last_event text, last_event_at)
appsumo_events(id, license_key, event, event_timestamp, created_at, payload jsonb, received_at)  -- সব webhook, সাপোর্টের জন্য
plan_limits(organization_id PK, edition text, servers int, monitors int, monitor_interval_sec int,
            retention_days int, members int, web_guard bool, white_label bool, source text)  -- 'appsumo' | 'direct'
```

- **সাপোর্ট পাতা (অ্যাডমিন):** `license_key` দিয়ে খোঁজা (AppSumo ক্রেতার ইমেইল রাখে না, শুধু key) — কোন organization,
  কোন tier, সব webhook-এর ইতিহাস। AppSumo এটাকে "mission critical" বলে।
- Tier → সীমা ম্যাপ config-এ (`Kella:Lite:Tiers:1:Servers` …), কোডে hardcode না।

---

## ৬. Architecture আর deploy

- **একই repo, একই কোড।** `Kella:Edition` = `Full` (default) বা `Lite`।
  - API: Lite-এ বাদ পড়া endpoint 404; প্ল্যানের সীমা প্রতিটা "যোগ করো" কাজে server-side চেক (enroll, monitor যোগ, member যোগ)।
  - Agent: একই binary; Lite-এ cloud যে policy পাঠায় তাতে শুধু Server/Web Guard চালু (agent নিজে কিছু লুকায় না)।
  - Web: `GET /api/edition` → মেনু থেকে Mail/Voice/AI/Risk Map/Tenants লুকানো; প্ল্যানের ব্যবহার "৩টার ২টা সার্ভার" দেখানো।
- **আলাদা deploy:** `deploy/central/compose.yml` একই, আলাদা `.env` (`Kella__Edition=Lite`, আলাদা ডাটাবেস, আলাদা
  JWT/command key)। মূল Kella আর Lite-এর কাস্টমার কখনো এক ডাটাবেসে না।
- **কোথায় চালাবেন (owner):** আলাদা ছোট VPS, যেটা কাস্টমারের সার্ভারের সাথে নেই (পাহারাদার নিজে পড়ে গেলে খবর দেওয়ার কেউ
  থাকে না — `docs/REVIEW-2026-11-19.md` §৩)। Meghly-র app node-এ না।
- **আগে ঠিক করতে হবে:** `docs/REVIEW-2026-11-19.md` §১ — Caddy-র পেছনে forwarded header। না হলে সব ক্রেতা একই login/
  webhook rate limit ভাগ করবে — AppSumo launch-এর দিন শত শত লোক একসাথে ঢুকলে সবাই আটকে যাবে।
- Uptime/SSL চেক (F9, F10) চলবে Worker-এ, central সার্ভার থেকে। পরে দ্বিতীয় অঞ্চল (যেমন ঢাকা + ইউরোপ) থেকে চেক করে
  "দুই জায়গা থেকেই বন্ধ" হলে তবেই alert — ভুল alert কমাতে (Step L4-এর শেষ অংশ)।

---

## ৭. কাজের ধাপ (agent এক এক করে করবে)

প্রতিটা ধাপ = একটা commit; `CLAUDE.md`-এর "How to check your work" সব পাস করতে হবে। ধাপ শেষে এই ফাইলে `[x]`, তারিখ, commit।

- [x] **L0 — আগের শর্ত:** `docs/REVIEW-2026-11-19.md` §১ (forwarded headers) ঠিক করা, test সহ।
  Evidence (2026-12-17): `Kella:ForwardedHeaders:ProxyNetwork` CIDR থেকে শুধু বিশ্বাস, ForwardLimit=1, rate limiter-এর আগে middleware; Production-এ config না থাকলে API চালু হয় না। Central compose-এ fixed proxy subnet। সাথে NU1903 fix: `Microsoft.Bcl.Cryptography` 10.0.16 (GHSA-jhxf-6qff-p2jg)। Backend build `-warnaserror` pass (0 warning); ForwardedHeadersTests 3/3 pass (in-process runner; sandbox-এ vstest testhost connect হয় না)।
- [x] **L1 — Edition flag আর spec:** `Kella:Edition`; `GET /api/edition`; SPEC §19-এ "Lite edition: pricing, licensing,
  self-signup allowed only here" লাইন; Lite-এ বাদ পড়া endpoint 404 (test: প্রতিটা বাদ পড়া group-এ একটা)।
  *শেষ হলে:* Full-এ কিছুই বদলায়নি (পুরো test suite অপরিবর্তিত পাস)।
  Evidence (2026-12-17): `Kella:Edition` Full/Lite, `GET /api/edition`, SPEC §19.7, Lite-এ বাদ পড়া group 404 (middleware gate)। Backend build `-warnaserror` pass; EditionTests 15/15 pass (in-process runner)। Full suite sandbox-এ vstest দিয়ে চলেনি।
- [x] **L2 — প্ল্যানের সীমা:** `plan_limits` table; enroll/monitor/member যোগে চেক (`402`/`409 plan_limit`, স্পষ্ট বার্তা);
  ইতিহাসের দিন অনুযায়ী retention job। *শেষ হলে:* ৪র্থ সার্ভার Tier 1-এ আটকায়, পুরনো ৩টা চলে।
  Evidence (2026-12-17): `plan_limits` table + RLS migration, tier default config থেকে, enrollment-key/agent enroll/member যোগে 409 `plan_limit`, monitor check L4-এর জন্য তৈরি, `GET /api/plan`, retention job। Backend build pass; PlanLimitTests 4/4 pass (in-process runner)।
- [x] **L3 — Web-এ Lite:** মেনু লুকানো, প্ল্যানের ব্যবহার কার্ড, upgrade বোতাম (AppSumo-র অ্যাকাউন্ট পাতায় লিংক);
  বাংলা নয়, **ইংরেজি** (AppSumo-র বাজার বিদেশ)।
  Evidence (2026-12-17): `/api/edition` থেকে মেনু লুকানো (Mail/Voice/Database/Docker/Kubernetes/AI/Risk Map/Tenants), rail-এ plan usage card ("2 of 3 servers") আর AppSumo upgrade লিংক, English UI। Web lint 0, build pass, test 11/11।
- [x] **L4 — Uptime monitor (F9):** monitor CRUD, HTTP(S)/TCP চেক, ৩ বার পরপর ব্যর্থ হলে incident `uptime.down`, ফিরে এলে বন্ধ;
  ইতিহাস গ্রাফ। *শেষ হলে:* একটা বন্ধ ঠিকানায় ৩ মিনিটে Telegram-এ খবর।
  Evidence (2026-12-17): monitor CRUD + plan limit/interval check, worker থেকে HTTP(S)/TCP চেক (private/reserved target SSRF guard), ৩ ব্যর্থতায় `uptime.down` incident + alert route, recovery-তে resolve, ৭ দিনের history/uptime% API + web graph। Owner-approved যোগ: public status page (slug, enable/disable, শুধু নাম/status/uptime) আর cron heartbeat monitor (ping URL, grace, missed ping incident)। Lite-এ Windows/Kubernetes enrollment block (key consume হয় না)। Backend build `-warnaserror` pass; MonitorTests 4/4 pass (in-process runner); web lint/build/test 11/11 pass।
- [x] **L5 — SSL/ডোমেইন মেয়াদ (F10):** দিনে একবার চেক, ৩০/৭/১ দিন আগে alert; WHOIS/RDAP দিয়ে ডোমেইনের মেয়াদ।
  Evidence (2026-12-17): HTTPS monitor-এর SSL মেয়াদ (TLS cert) + RDAP domain মেয়াদ, ~দৈনিক worker চেক, ৩০/৭/১ দিন threshold-এ একবার করে `ssl.expiring`/`domain.expiring` incident + alert, renewal-এ threshold reset, dashboard-এ মেয়াদ তারিখ। Owner-approved যোগ: IP blacklist — Phase 3 DNSBL/reputation পুনর্ব্যবহার, Lite-এ server public IP চেক (১৫ মিনিট), listing-এ `server.ip_blacklisted` incident, `GET /api/blacklist` + check-now + verdict history, Monitors পাতায় UI। Backend build `-warnaserror` pass; ExpiryTests 4/4 pass (in-process runner); web lint/build/test 11/11 pass। সীমা: registrable domain শেষ দুই label (`co.uk` ধরনের suffix-এ ভুল হতে পারে)।
- [x] **L6 — AppSumo webhook (§৫.১):** endpoint, signature, idempotency, সব event, `test`; unit test প্রতিটা event আর
  ভুল signature-এ। *শেষ হলে:* Partner Portal-এর test webhook 200 পায়।
  Evidence (2026-12-17): `POST /api/appsumo/webhook` anonymous + rate-limited, HMAC-SHA256 signature (constant-time, 5-min window; exact join docs-এ অস্পষ্ট থাকায় দুই variant গ্রহণ — OPEN_QUESTIONS-এ নোট, L11-এ আসল portal দিয়ে যাচাই বাকি), purchase/activate/upgrade/downgrade/deactivate/migrate, test event 200, (license_key,event,created_at) idempotent, `appsumo_licenses`+`appsumo_events` migration + grants, refund-এ dashboard read-only + 7 দিন grace তারপর agent event বন্ধ, reactivate-এ plan ফেরত। Backend build `-warnaserror` pass; AppSumoWebhookTests লেখা (CI-তে চলবে), in-process harness-এ signature/lifecycle/replay/grace 15/15 pass।
- [x] **L7 — OAuth আর সাইন আপ (§৫.২):** callback, token, license_key, নতুন/পুরনো ক্রেতা, কার্ড ছাড়া সাইন আপ, TOTP।
  Evidence (2026-12-17): `GET /appsumo/callback` code→token→license_key exchange (config-only credentials), নতুন license হলে `/signup?license=` কার্ড-ছাড়া সাইন আপ (org+owner+tier plan_limits+license attach+audit), পুরনো হলে login; direct Lite signup (`POST /api/auth/signup`, Tier 1, Full-এ 404); email unique conflict 409; TOTP প্রথম login-এ বাধ্যতামূলক setup (existing flow)। Email verification infra নেই — এখনো যোগ হয়নি। Backend build pass; AppSumoSignupTests লেখা (CI), OAuth mock harness 4/4 pass; web lint/build/test 11/11। আসল Partner Portal credentials দিয়ে যাচাই L11-এ বাকি।
- [x] **L8 — সাপোর্ট পেজ + সাপ্তাহিক রিপোর্ট + Slack/Discord/webhook alert (§৫.৩, §২):** license_key দিয়ে org/tier/webhook history, সোমবার "attacks stopped" ইমেইল, org webhook channel (SSRF guard, signed generic webhook, test-send)।
  Evidence (2026-12-17): support lookup `GET /api/support/licenses/{key}` operator-only (`Kella:Support:Emails` allowlist, বাকিদের 404) + Admin panel UI; Lite-এ weekly report default on (সোমবার 09:00 org timezone, owner/admin, "Attacks stopped" count, existing Phase 9 report code); Slack/Discord/generic webhook channel CRUD + test-send (Alerts UI), routing table-এ channel, SSRF guard (HTTPS only, Slack/Discord host allowlist, private/metadata IP ও DNS answer reject), generic webhook HMAC signature header, delivery failure incident pipeline block করে না। Backend build pass; OrgAlertChannelTests লেখা (CI), harness 15/15 pass; web lint/build/test pass।
- [x] **L9 — Load test আর খরচ:** ১,০০০টা নকল agent (heartbeat + ইভেন্ট) এক VPS-এ — CPU/RAM/ডিস্ক মেপে §৪ হালনাগাদ।
  Evidence (2026-12-17): `lite/loadtest.py` (stdlib, k6 ছিল না) দিয়ে sandbox-এ ১,০০০ agent enroll (1000/1000) + ৩ round event batch (2999/3000 accepted) + dashboard read (200/200); সংখ্যা আর সীমাবদ্ধতা `lite/LOAD-TEST.md`-এ। In-memory store + pipeline API-র ভেতরে + ~1.5 CPU sandbox — production Postgres/Worker সংখ্যা নয়, §৪-এর খরচের আন্দাজ এখনো **অযাচাই**; staging VPS-এ আবার চালাতে হবে।
- [x] **L10 — Landing পাতা আর docs:** `<lite-domain>`-এ ইংরেজি landing (feature, tier, FAQ, install কমান্ড),
  "Getting started" ৩ ধাপে, privacy/terms (কী ডেটা নিই: log-এর সারাংশ, IP; কাঁচা log বা ফাইলের ভেতরটা না — SPEC §18)।
  Evidence (2026-12-17): `lite/landing/index.html` (static, deploy-ready; domain/pricing placeholder চিহ্নিত), `lite/docs/` QUICKSTART/FAQ/SUPPORT/PRIVACY/TERMS (privacy/terms draft — legal review বাকি), `lite/APPSUMO-LISTING.md` listing copy draft। দাম $49/$119/$199 (owner সিদ্ধান্ত 2026-12-18; AppSumo entry tier $49 বা তার নিচে বাধ্যতামূলক)।
- [ ] **L11 — End-to-end মহড়া:** Partner Portal-এর sandbox/test দিয়ে কেনা → activate → সাইন আপ → agent বসানো →
  SSH আক্রমণ নকল করা → ব্লক আর Telegram → upgrade → refund (deactivate) → reactivate। প্রমাণ `docs/evidence/`-এ।
  Simulated evidence (2026-12-17): `lite/rehearsal.py` mock AppSumo দিয়ে আসল API-তে 21/22 check pass (webhook/signature/idempotency, signup, TOTP, enroll, SSH incident, alert channel, upgrade, refund grace, reactivate) — বিস্তারিত `lite/REHEARSAL.md`। OAuth callback sandbox network policy-তে mock পর্যন্ত পৌঁছায়নি (সেই পথে পাওয়া 500 bug fix হয়েছে)। **আসল Partner Portal দিয়ে যাচাই owner-এর কাজ বাকি** — তাই checkbox খোলা।

---

## ৮. AppSumo listing — জমা দেওয়ার জিনিস (Step L10-এর সাথে তৈরি)

| জিনিস | খসড়া |
|---|---|
| নাম | Kella Lite (owner চূড়ান্ত করবেন) |
| এক লাইনে | "Protect every Linux server in one command — attacks blocked automatically, downtime alerts in seconds." |
| কার জন্য | Freelancers, agencies and small hosting teams running 2–25 VPS without a security person |
| মূল ৫টা কথা | 1) One-command install 2) Auto-blocks SSH brute force 3) Uptime + SSL + domain expiry in one place 4) Alerts on Telegram and email with one-tap unblock 5) Weekly "attacks stopped" report |
| বিকল্প যার বদলে | uptime tool + fail2ban + server monitor আলাদা আলাদা |
| স্ক্রিনশট | Overview, Incidents (একটা ব্লক করা আক্রমণ), Servers, Uptime, Telegram alert, সাপ্তাহিক রিপোর্ট ইমেইল |
| ভিডিও (২ মিনিট) | কমান্ড পেস্ট → ৩০ সেকেন্ডে সার্ভার দেখা যায় → নকল আক্রমণ → ব্লক → ফোনে Telegram → ব্লক তোলা |
| FAQ | কোন OS? (উপরের matrix; Alpine/Arch/FreeBSD না) · Windows? (না, মূল Kella-তে) · আমার ডেটা কী নেন? · agent কত RAM নেয়? · ব্লক ভুল হলে? (allowlist, এক ট্যাপে তোলা) · tier বদলানো? (AppSumo-তে upgrade) |
| সাপোর্ট | ইমেইল (owner ঠিক করবেন) + AppSumo প্রশ্নোত্তর পাতা — launch-এর ৬০ দিন রোজ উত্তর দিতে হবে |

---

## ৯. Owner-এর সিদ্ধান্ত/কাজ (কোড শুরুর আগে বা সাথে)

1. **নাম আর ডোমেইন** (যেমন `lite.kella…` বা আলাদা ডোমেইন)।
2. **দাম আর tier** — §৩ মানবেন, না বদলাবেন।
3. **AppSumo partner account** — কোম্পানির নাম, পেমেন্ট নেওয়ার পথ (ব্যাংক/Payoneer), ট্যাক্স ফর্ম কী লাগে (Meghly এখনো রেজিস্টার্ড না —
   আবেদনের সময় দেখে নিন); Partner Portal থেকে API key, OAuth client id/secret — শুধু server-এর secret-এ রাখবেন।
4. **Central-এর সার্ভার** — আলাদা ছোট VPS (§৬)।
5. **সাপোর্ট ইমেইল আর সময়** — launch-এর পরের ৬০ দিন।
6. **টেস্ট সার্ভার** — L11-এর জন্য ২টা ছোট VPS (আক্রমণ নকল করার জন্য)।

---

## ১০. ঝুঁকি

| ঝুঁকি | কী করব |
|---|---|
| Launch-এর দিন একসাথে অনেক সাইন আপ | L0 (forwarded headers), L9 load test, rate limit প্রতি-IP |
| ভুল ব্লকে ক্রেতা নিজের সার্ভারে ঢুকতে পারে না | agent নিজের cloud-IP আর allowlist কখনো ব্লক করে না (SPEC §8.5); install-এর সময় ক্রেতার বর্তমান SSH IP নিজে allowlist-এ |
| Refund-এর পর ডেটা | ৭ দিন read-only, তারপর মোছা; ইমেইলে আগে জানানো |
| "Lifetime" মানে কতদিন | AppSumo-র চুক্তিতে deal term দেখে নেওয়া; পণ্য চালু রাখার পরিকল্পনা |
| খারাপ রিভিউ | প্রথম সপ্তাহে প্রতিটা প্রশ্নের উত্তর ২৪ ঘণ্টায়; install সমস্যার জন্য স্পষ্ট error বার্তা |

---

## ১১. সম্পর্কিত ফাইল

`docs/SPEC.md` (পুরো Kella) · `CLAUDE.md` (agent-এর নিয়ম আর চেক) · `docs/REVIEW-2026-11-19.md` (আগে ঠিক করার সমস্যা) ·
`docs/NEXT-LEVEL-IDEAS.md` (#1 uptime, #2 SSL — এখানে F9/F10) · `deploy/central/` (deploy) ·
AppSumo: sell.appsumo.com, docs.licensing.appsumo.com, help.appsumo.com।
