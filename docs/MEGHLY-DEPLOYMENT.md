# Kella কে Meghly সার্ভারে চালু করার গাইড

এই গাইডে শুরু থেকে শেষ পর্যন্ত ধাপে ধাপে দেখানো হয়েছে, কীভাবে Kella কে Meghly-র সার্ভারে চালু করবে। Meghly panel, YoMail আর MeghlyVoice যেভাবে চলছে সেভাবেই চলবে, কিছু বদলাতে হবে না। শেষে আছে আমাদের 240 সার্ভারে (4 GB RAM) Kella চালালে কী কী সমস্যা হতে পারে।

বিস্তারিত দরকার হলে দেখো: [OPERATOR-GUIDE.md](OPERATOR-GUIDE.md) আর [DEPLOYMENT-HANDOFF.md](DEPLOYMENT-HANDOFF.md)।

---

## পুরো ছবিটা এক নজরে

```
ইন্টারনেট
   │  443 (HTTPS)
   ▼
সার্ভারের এখনকার proxy (nginx/Caddy) ── meghlycloud.com, panel, voice … যেমন চলছে তেমনই থাকবে
   │  kella.meghlycloud.com
   ▼
127.0.0.1:8090  →  Kella gateway → web + api → worker
                                   └─ postgres, nats, metrics (এগুলোর কোনো port বাইরে খোলা থাকে না)
```

- Kella একটা আলাদা Docker stack (`kella`)। এর ডেটাবেস আর volume সব আলাদা। YoMail বা Meghly-র ডেটাবেসের সাথে কোনো সম্পর্ক নেই।
- 80 আর 443 port এখনকার proxy-র কাছেই থাকবে। Kella শুধু সার্ভারের ভেতরের 127.0.0.1:8090 port-এ চলবে।
- Service মোট ৯টা। এর মধ্যে ৭টা সবসময় চলে: postgres, nats, metrics, api, worker, web, gateway। বাকি ২টা (migrate, roles) চালু করার সময় একবার চলে বন্ধ হয়ে যায়।

---

## ধাপ ০: যা যা লাগবে

| কোথায় | কী লাগবে |
|---|---|
| তোমার PC (build বানানোর জন্য) | WSL (Ubuntu), Docker Desktop (WSL চালু করা থাকবে), Go 1.24, Python 3.11+, OpenSSL 3 |
| সার্ভার | Docker আর Docker Compose, SSH করার সুযোগ, কমপক্ষে ৫ GB খালি ডিস্ক |
| DNS | `kella.meghlycloud.com` এর A record সার্ভারের IP-তে দেওয়া থাকবে |

> Build সার্ভারে বানাবে না, PC-তে বানাবে। .NET আর Go-র build অনেক RAM খায়, 4 GB সার্ভারে করলে চলতে থাকা সার্ভিসগুলো আটকে যেতে পারে।

---

## ধাপ ১: কোড push করো (PC, PowerShell)

```powershell
cd D:\Kella
git push origin main
```

---

## ধাপ ২: Key আর পাসওয়ার্ড বানাও (PC, WSL, শুধু প্রথমবার)

Key গুলো রাখবে repo-র **বাইরে** (`~/kella-keys`)। কখনো git-এ commit করবে না।

```bash
mkdir -p ~/kella-keys && chmod 700 ~/kella-keys && cd ~/kella-keys
# release সাইন করার key (Ed25519)
openssl genpkey -algorithm ed25519 -out release-key.pem
openssl pkey -in release-key.pem -pubout -out trusted-kella-release.pem
chmod 600 release-key.pem

# central.env এর জন্য চারটা গোপন মান। এগুলো কোথাও নিরাপদে লিখে রাখো।
echo "KELLA_POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "KELLA_RUNTIME_PASSWORD=$(openssl rand -hex 24)"
echo "KELLA_JWT_KEY=$(openssl rand -hex 32)"
echo "KELLA_COMMAND_KEY=$(openssl rand -base64 32)"
```

- `release-key.pem` শুধু তোমার PC-তে থাকবে। সার্ভারে নিতে হবে শুধু `trusted-kella-release.pem` (public key)।
- `KELLA_COMMAND_KEY` হলো agent-কে কমান্ড পাঠানোর key। release key আর এটা সবসময় আলাদা রাখবে।

---

## ধাপ ৩: Release bundle বানাও (PC, WSL)

```bash
cd /mnt/d/Kella
KELLA_RELEASE_SIGNING_KEY=~/kella-keys/release-key.pem bash deploy/build-release.sh 0.1.2 ./out/kella-0.1.2
sh deploy/verify-bundle.sh ./out/kella-0.1.2 ~/kella-keys/trusted-kella-release.pem
```

`out/kella-0.1.2` ফোল্ডারে যা থাকবে: image archive (`kella-images.tar`), agent-এর ফাইল, `central/` ফোল্ডার (compose, Caddyfile, script), আর সাইন করা `release.json`।

পরের প্রতিটা নতুন build-এ version বাড়াবে: 0.1.3, 0.1.4 … একই নামের output ফোল্ডার আগে থেকে থাকলে স্ক্রিপ্ট বন্ধ হয়ে যাবে।

---

## ধাপ ৪: সার্ভারে কপি করো

```bash
scp -r ./out/kella-0.1.2 root@SERVER_IP:/opt/
scp ~/kella-keys/trusted-kella-release.pem root@SERVER_IP:/opt/kella-0.1.2/
```

---

## ধাপ ৫: সার্ভার তৈরি আছে কিনা দেখো (সার্ভার, SSH)

```bash
free -h                         # কতটা RAM খালি আছে (নিচে 4 GB অংশটা পড়ে নাও)
df -h /var/lib/docker           # খালি ডিস্ক কমপক্ষে ৫ GB
ss -ltn | grep -E ':8090|:8453' # কিছু না এলে port দুটো খালি
```

Swap না থাকলে 2 GB swap যোগ করো। 4 GB সার্ভারে এটা খুব জরুরি:

```bash
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
```

---

## ধাপ ৬: Image লোড করো

```bash
cd /opt/kella-0.1.2
sha256sum -c SHA256SUMS
docker load -i kella-images.tar
docker images | grep kella      # kella-api, kella-worker, kella-web, kella-operator দেখাবে
```

---

## ধাপ ৭: `central.env` লেখো

```bash
cd /opt/kella-0.1.2/central
umask 077
cp central.env.example central.env
cp providers.env.example providers.env
nano central.env
```

`central.env` এ এই মানগুলো বসাও:

```
KELLA_VERSION=0.1.2
KELLA_STACK_NAME=kella
KELLA_BIND_ADDRESS=127.0.0.1
KELLA_HTTP_PORT=8090
KELLA_HTTPS_PORT=8453
KELLA_DOMAIN=:80
KELLA_PUBLIC_URL=https://kella.meghlycloud.com
KELLA_METRICS_RETENTION=15d
KELLA_POSTGRES_PASSWORD=<ধাপ ২ থেকে>
KELLA_RUNTIME_PASSWORD=<ধাপ ২ থেকে>
KELLA_JWT_KEY=<ধাপ ২ থেকে>
KELLA_COMMAND_KEY=<ধাপ ২ থেকে>
KELLA_PROVIDER_ENV_FILE=./providers.env
```

- `KELLA_BIND_ADDRESS=127.0.0.1` দেওয়ায় Kella বাইরে থেকে সরাসরি খোলা যাবে না। ঢুকতে হবে শুধু proxy দিয়ে।
- `KELLA_DOMAIN=:80` মানে Kella-র gateway নিজে SSL নেবে না। SSL দেবে এখনকার proxy।
- Telegram, SMTP বা AI provider-এর key গুলো `providers.env` এ বসবে। পরে বসালেও চলবে।

---

## ধাপ ৮: 4 GB সার্ভারের জন্য RAM-এর সীমা ঠিক করো

একই ফোল্ডারে `compose.small-host.yml` নামে একটা ফাইল বানাও। এটা না দিলে Kella যত ইচ্ছা RAM নিতে পারে। তখন RAM ফুরিয়ে গেলে Linux Meghly বা কাস্টমারের প্রসেস বন্ধ করে দিতে পারে।

```yaml
services:
  postgres: { mem_limit: 512m }
  nats:     { mem_limit: 192m }
  metrics:
    mem_limit: 256m
    command: ['-retentionPeriod=${KELLA_METRICS_RETENTION:-15d}', '-dedup.minScrapeInterval=1ms', '-memory.allowedPercent=40']
  api:
    mem_limit: 384m
    environment: { DOTNET_gcServer: "0" }
  worker:
    mem_limit: 512m
    environment: { DOTNET_gcServer: "0" }
  web:      { mem_limit: 64m }
  gateway:  { mem_limit: 128m }
```

সব মিলিয়ে Kella সর্বোচ্চ প্রায় 2 GB RAM নিতে পারবে। সাধারণ সময়ে নেবে 1 থেকে 1.3 GB।

---

## ধাপ ৯: Kella চালু করো

```bash
cd /opt/kella-0.1.2/central
docker compose --env-file central.env -f compose.yml -f compose.small-host.yml up -d
docker compose --env-file central.env -f compose.yml -f compose.small-host.yml ps -a
curl -s http://127.0.0.1:8090/health
```

ঠিক থাকলে ৭টা service দেখাবে "running"। `migrate` আর `roles` দেখাবে "exited (0)", এর মানে ওদের কাজ ঠিকমতো শেষ হয়েছে।

এরপর থেকে কমান্ড ছোট রাখতে চাইলে একটা alias বানিয়ে নাও:

```bash
alias kdc='docker compose --env-file /opt/kella-0.1.2/central/central.env -f /opt/kella-0.1.2/central/compose.yml -f /opt/kella-0.1.2/central/compose.small-host.yml'
```

---

## ধাপ ১০: Proxy-তে Kella-র site যোগ করো

**nginx হলে** `/etc/nginx/sites-available/kella.meghlycloud.com` ফাইলে:

```nginx
server {
    listen 80;
    server_name kella.meghlycloud.com;
    client_max_body_size 20m;
    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 60s;
    }
}
```

```bash
ln -s /etc/nginx/sites-available/kella.meghlycloud.com /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
certbot --nginx -d kella.meghlycloud.com
```

**Caddy হলে** এখনকার Caddyfile-এ শুধু এটুকু যোগ করো:

```
kella.meghlycloud.com {
    reverse_proxy 127.0.0.1:8090
}
```

তারপর browser-এ `https://kella.meghlycloud.com` খুলে দেখো Kella-র হোম পেজ আসছে কিনা।

---

## ধাপ ১১: প্রথম প্রতিষ্ঠান আর Owner বানাও

```bash
cd /opt/kella-0.1.2/central
export Kella__OrgAdmin__Actor=ops
read -r -s -p 'Owner password: ' Kella__OrgAdmin__OwnerPassword
export Kella__OrgAdmin__OwnerPassword
docker compose --env-file central.env -f compose.yml run --rm \
  -e Kella__OrgAdmin__Actor -e Kella__OrgAdmin__OwnerPassword \
  migrate org-admin create 'Meghly' owner@meghlycloud.com 'Meghly Owner' en
unset Kella__OrgAdmin__OwnerPassword
```

তারপর `https://kella.meghlycloud.com/login` এ লগইন করো। TOTP (Authenticator app) চালু করো। Owner হিসেবে লগইন করলে `/admin` পেজে নিয়ে যাবে।

দেখে নাও সব ঠিক আছে কিনা:
- Overview-তে "Attack attempts per hour" গ্রাফ আছে কিনা।
- Worker চালু হওয়ার এক-দুই মিনিটের মধ্যে Risk Map নিজে থেকে চালু হয়েছে কিনা।

---

## ধাপ ১২: যে সার্ভার পাহারা দেবে, সেখানে agent বসাও

1. Dashboard-এ **Servers** পেজে গিয়ে একবার ব্যবহার করা যায় এমন একটা enrollment key বানাও।
2. Bundle-টা (অথবা শুধু agent-এর ফাইলগুলো আর `trusted-kella-release.pem`) ওই সার্ভারে কপি করো।
3. তারপর চালাও:

```bash
sudo sh ./install.sh --release-public-key ./trusted-kella-release.pem \
  --cloud https://kella.meghlycloud.com --key ONE_USE_ENROLLMENT_KEY
sudo sh ./install.sh --diagnostics
sudo journalctl -u kella-agent -n 60
```

- নতুন agent শুরুতে **dry-run** মোডে থাকে। মানে শুধু দেখে আর জানায়, কাউকে block করে না। এই মোডে কয়েকদিন রেখে দেখো।
- block চালু করার আগে allowlist-এ এগুলো রাখো: নিজের অফিসের IP, মনিটরিং-এর IP, payment gateway আর SIP carrier-এর IP।
- Agent যে Kella-র ঠিকানায় রিপোর্ট পাঠায় (cloud endpoint), সেই IP সে কখনো block করে না।

---

## ধাপ ১৩: নিয়মিত কাজ (cron)

```bash
crontab -e
```

```
# প্রতি মাসে event partition আগে থেকে বানিয়ে রাখা
0 3 1 * *  KELLA_CENTRAL_ENV=/opt/kella-0.1.2/central/central.env sh /opt/kella-0.1.2/central/prepare-partitions.sh
# প্রতিদিন backup (পরে সার্ভারের বাইরে কপি করবে)
30 2 * * * KELLA_CENTRAL_ENV=/opt/kella-0.1.2/central/central.env sh /opt/kella-0.1.2/central/backup.sh /backups/kella-$(date +\%F)
```

পুরোনো ইভেন্ট মোছার স্ক্রিপ্ট `retention.sh` প্রথমে `--apply` ছাড়া চালাবে। দেখে নিশ্চিত হলে তারপর `--apply` দিয়ে চালাবে (OPERATOR-GUIDE দেখো)। নতুন version-এ গেলে cron-এর path-এ নতুন ফোল্ডারের নাম বসাতে ভুলো না।

---

## ধাপ ১৪: পরের version-এ আপডেট

1. PC-তে নতুন bundle বানাও, যেমন `0.1.3`। তারপর সার্ভারে কপি করে `docker load` চালাও।
2. Backup নাও: `backup.sh`।
3. নতুন ফোল্ডারে পুরোনো `central.env`, `providers.env` আর `compose.small-host.yml` কপি করো। তারপর `KELLA_VERSION=0.1.3` বসাও।
4. `up -d` চালাও। Migration নিজে থেকেই চলবে।
5. দেখে নাও health, লগইন আর ইভেন্ট আসা ঠিক আছে কিনা।
6. আগের bundle আর backup রেখে দাও, যতদিন না নতুনটা ঠিকমতো চলছে।

---

## 240 সার্ভারে (4 GB RAM) Kella চালালে কী কী সমস্যা হতে পারে

**সংক্ষেপে:** চলবে। তবে শর্ত হলো RAM-এর সীমা (ধাপ ৮) আর swap (ধাপ ৫) দিতে হবে, আর সার্ভারে এখন যা চলছে সেগুলো মিলিয়ে 2 GB-র বেশি RAM খাওয়া যাবে না। এর বেশি খেলে Kella-কে আলাদা সার্ভারে নেওয়াই ভালো।

### ১. RAM: সবচেয়ে বড় ঝুঁকি

| Service | সাধারণ সময়ে | সীমা (ধাপ ৮) |
|---|---|---|
| postgres | 150–350 MB | 512 MB |
| worker (.NET) | 200–400 MB | 512 MB |
| api (.NET) | 150–300 MB | 384 MB |
| metrics (VictoriaMetrics) | 80–200 MB | 256 MB |
| nats | 30–80 MB | 192 MB |
| gateway + web | 30–60 MB | 192 MB |
| kella-agent | 50 MB-এর কম | — |
| **মোট** | **প্রায় 1–1.3 GB** | **প্রায় 2 GB** |

- 4 GB-র মধ্যে OS আর Docker নিজেই প্রায় 400–600 MB নেয়। তাই Meghly panel, কাস্টমারের প্রজেক্ট আর অন্য সব মিলিয়ে **1.5 GB-র বেশি** RAM খেলে চাপ পড়বে।
- RAM-এর সীমা না দিলে VictoriaMetrics আর .NET পুরো সার্ভারের RAM দেখে যত খুশি RAM নিতে পারে। তখন RAM ফুরিয়ে গেলে Linux যেকোনো প্রসেস বন্ধ করে দিতে পারে, কাস্টমারের সাইটও।
- Worker সীমায় (512 MB) পৌঁছালে Docker সেটাকে নিজে থেকে আবার চালু করবে। ঘনঘন restart হলে (`docker stats` আর `kdc ps` দিয়ে দেখো) worker-এর সীমা 768 MB করো।

### ২. ডিস্ক

- আক্রমণ বেশি হলে ইভেন্টের সংখ্যা দ্রুত বাড়ে। 30 দিন রাখলে কয়েক GB হয়ে যেতে পারে। `retention.sh` আর metrics-এর retention 15 দিন রাখো। প্রতি সপ্তাহে `df -h` দেখো।
- ডিস্ক ভরে গেলে Postgres বন্ধ হয়ে যাবে। তখন একই ডিস্কে থাকা অন্য সার্ভিসগুলোও বিপদে পড়বে।

### ৩. CPU

- সাধারণ সময়ে CPU কম লাগে। তবে প্রতি ১০ মিনিটে Risk Map-এর হিসাব আর বড় আক্রমণের সময় rule চালানোয় অল্প সময়ের জন্য CPU বেড়ে যায়। 2 vCPU থাকলে সমস্যা হবে না, 1 vCPU হলে একটু ধীর লাগতে পারে।
- Build কখনো সার্ভারে বানাবে না (ধাপ ০ দেখো)।

### ৪. যে সার্ভার পাহারা দেয় আর যাকে পাহারা দেয়, দুটো একই

- এই সার্ভার পুরো বন্ধ হয়ে গেলে Kella-ও বন্ধ হয়ে যাবে। তখন কেউ alert পাঠাবে না। সাথে বাইরের কোনো সহজ uptime মনিটর (যেমন UptimeRobot) রাখো।
- Kella যখন কোনো IP block করে, সেটা পুরো সার্ভারের জন্য block হয়। তাই একজন কাস্টমারের সমস্যায় অন্য কাস্টমারও আটকে যেতে পারে। শুরুতে dry-run রাখো, আর block-গুলো হাতে approve করার মোডে রাখো।

### ৫. Port আর অন্যান্য

- 80 আর 443 Kella ধরবে না (`127.0.0.1:8090`), তাই এখনকার কিছুর সাথে ঝামেলা হবে না।
- Kella-র নিজের Postgres, NATS আর metrics-এর কোনো port বাইরে খোলা থাকে না। অন্য কোনো Postgres-এর সাথেও ঝামেলা হবে না।
- Backup অবশ্যই সার্ভারের বাইরে রাখবে। একই সার্ভারে রাখলে সার্ভার নষ্ট হলে backup-ও হারাবে।

### কখন আলাদা সার্ভারে নেবে

- `free -h` দেখালো Kella চালু হওয়ার পরও 500 MB-র কম "available" থাকছে।
- Swap সবসময় ব্যবহার হচ্ছে, বা worker ঘনঘন restart হচ্ছে।
- অনেকগুলো সার্ভারে (৫টার বেশি) agent বসাতে হচ্ছে, বা প্রতিদিন লাখের বেশি ইভেন্ট আসছে।

এর যেকোনোটা হলে Kella-কে আলাদা একটা ছোট VPS-এ নাও। 2 vCPU আর 4 GB হলে শুধু Kella-র জন্য যথেষ্ট। পুরোনো সার্ভারে তখন শুধু agent থাকবে।
