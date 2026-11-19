# Kella deploy গাইড: 103.169.160.240 সার্ভার (Meghly panel)

এই গাইডে শুরু থেকে শেষ পর্যন্ত, একটার পর একটা ধাপে লেখা আছে কীভাবে Kella চালু করবে **103.169.160.240** সার্ভারে। এটা Meghly panel-এর সার্ভার: 4 GB RAM, আর প্রতিটা অ্যাপ cgroup দিয়ে আলাদা ভাগে চলে।

কোন কাজ কোথায় হবে:

| কাজ | কোথায় |
|---|---|
| কোড লেখা, commit, push | তোমার PC (`D:\Kella`) |
| Build বানানো (image আর agent) | তোমার PC (WSL) |
| Build সার্ভারে নামানো আর চালু করা | 103.169.160.240 (SSH) |
| ডোমেইন আর proxy | Meghly panel, অথবা সার্ভারের nginx |
| টেস্ট | ব্রাউজার আর সার্ভার |

আরো বিস্তারিত দরকার হলে: [OPERATOR-GUIDE.md](OPERATOR-GUIDE.md), [DEPLOYMENT-HANDOFF.md](DEPLOYMENT-HANDOFF.md)।

---

## পুরো ছবিটা

```
তোমার PC (D:\Kella)
  ├─ git push ───────────────────────────→ GitHub (devshohag/Kella)
  └─ build-release.sh → out/kella-0.1.2/ (image + agent + central ফাইল, সাইন করা)
            │  scp
            ▼
103.169.160.240  (4 GB, Meghly panel, cgroup)
  ├─ proxy :443 (panel যেটা চালায়) ── kella.meghlycloud.com ──→ 127.0.0.1:8090
  ├─ kella.slice  (MemoryMax 2G)
  │     └─ Docker stack "kella": gateway, web, api, worker, postgres, nats, metrics
  │                              (+ migrate, roles: একবার চলে বন্ধ হয়)
  ├─ panel-এর অন্য অ্যাপ, নিজ নিজ cgroup ভাগে, যেমন চলছে
  └─ kella-agent (systemd, root, 50 MB-এর কম), এই সার্ভারকেই পাহারা দেয়
```

- Kella **panel-এর কাস্টমার অ্যাপ হিসেবে চলবে না।** এটা সার্ভারের নিজের সার্ভিস হিসেবে চলবে, আলাদা `kella.slice` ভাগে। কারণ Kella-র Docker লাগে, আর agent-কে root হিসেবে firewall বদলাতে হয়।
- Panel-কে শুধু জানিয়ে রাখতে হবে যে 2 GB RAM Kella-র জন্য রাখা আছে, যাতে কাস্টমারদের সেটা দিয়ে না দেয় (ধাপ ১১)।
- 80 আর 443 port panel-এর proxy-র কাছেই থাকবে। Kella শুধু `127.0.0.1:8090`-এ শোনে, বাইরে থেকে সরাসরি খোলা যায় না।

---

# অংশ ক: প্রথমবার সেটআপ (শুধু একবার করতে হবে)

## ধাপ ১: PC-তে যা লাগবে

- **WSL (Ubuntu)।** PowerShell-এ: `wsl --install -d Ubuntu`
- **Docker Desktop।** Settings → Resources → WSL integration → Ubuntu চালু রাখো।
- **WSL-এর ভেতরে এগুলো install করো:**
  ```bash
  sudo apt update && sudo apt install -y python3 openssl git
  wget https://go.dev/dl/go1.24.7.linux-amd64.tar.gz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.24.7.linux-amd64.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc && source ~/.bashrc
  go version && docker version && openssl version
  ```

## ধাপ ২: Key আর পাসওয়ার্ড বানাও (PC, WSL)

Key গুলো রাখবে repo-র **বাইরে** (`~/kella-keys`)। কখনো git-এ commit করবে না, কাউকে পাঠাবে না।

```bash
mkdir -p ~/kella-keys && chmod 700 ~/kella-keys && cd ~/kella-keys
openssl genpkey -algorithm ed25519 -out release-key.pem          # release সাইন করার key, শুধু PC-তে থাকবে
openssl pkey -in release-key.pem -pubout -out trusted-kella-release.pem   # public key, সার্ভারে যাবে
chmod 600 release-key.pem
{
  echo "KELLA_POSTGRES_PASSWORD=$(openssl rand -hex 24)"
  echo "KELLA_RUNTIME_PASSWORD=$(openssl rand -hex 24)"
  echo "KELLA_JWT_KEY=$(openssl rand -hex 32)"
  echo "KELLA_COMMAND_KEY=$(openssl rand -base64 32)"
} > secrets-103.169.160.240.env
chmod 600 secrets-103.169.160.240.env
```

`secrets-103.169.160.240.env` আর `release-key.pem` এর একটা কপি password manager-এ রেখে দাও। হারালে পুরোনো ডেটা আর agent-গুলো আর ব্যবহার করা যাবে না।

## ধাপ ৩: DNS ঠিক করো

তোমার ডোমেইনের DNS-এ একটা A record যোগ করো:

| নাম | টাইপ | মান |
|---|---|---|
| `kella.meghlycloud.com` | A | `103.169.160.240` |

ঠিক হয়েছে কিনা দেখতে: `nslookup kella.meghlycloud.com`। উত্তরে `103.169.160.240` আসতে হবে।

## ধাপ ৪: সার্ভার তৈরি আছে কিনা দেখো (103.169.160.240)

```bash
ssh root@103.169.160.240

whoami                              # root আসতে হবে
docker --version && docker compose version
docker info | grep -i cgroup        # "Cgroup Driver: systemd" আর "Cgroup Version: 2" আশা করছি
free -h                             # "used" 1.5 GB-এর কম হলে ভালো
nproc                               # কয়টা CPU
df -h /var/lib/docker               # কমপক্ষে ৫ GB খালি
ss -ltn | grep -E ':8090|:8453'     # কিছু না এলে port দুটো খালি
```

Docker install করা না থাকলে: `curl -fsSL https://get.docker.com | sh`

**Swap যোগ করো।** 4 GB সার্ভারে এটা জরুরি। আগে থেকে থাকলে এই ধাপ বাদ দাও:

```bash
swapon --show
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
```

## ধাপ ৫: Kella-র জন্য cgroup ভাগ বানাও (`kella.slice`)

এতে Kella-র ৯টা service মিলে কখনো 2 GB RAM আর দেড়টা CPU-র বেশি নিতে পারবে না। Panel-এর অন্য অ্যাপগুলো নিরাপদ থাকবে।

```bash
cat > /etc/systemd/system/kella.slice <<'SLICE'
[Unit]
Description=Kella security platform
[Slice]
MemoryHigh=1800M
MemoryMax=2G
CPUQuota=150%
SLICE
systemctl daemon-reload
systemctl start kella.slice
systemctl status kella.slice --no-pager
```

> `docker info`-তে যদি "Cgroup Driver: cgroupfs" দেখায়, তাহলে ধাপ ৮-এ `cgroup_parent: kella.slice` এর জায়গায় `cgroup_parent: /kella` লিখবে, আর এই slice ফাইলটা লাগবে না। সীমা তখন শুধু `mem_limit` থেকে আসবে।

---

# অংশ খ: প্রতিবার build আর deploy (প্রতিটা নতুন version-এ)

নিচের উদাহরণে version ধরা হয়েছে **0.1.2**। পরের বার 0.1.3, তার পরের বার 0.1.4, এভাবে বাড়াবে।

## ধাপ ৬: কোড push করো (PC, PowerShell)

```powershell
cd D:\Kella
git status            # সব commit হয়েছে কিনা দেখো
git push origin main
```

## ধাপ ৭: Build বানাও (PC, WSL)

```bash
cd /mnt/d/Kella
git pull                                     # PC-র কোড GitHub-এর সাথে মিলিয়ে নাও
KELLA_RELEASE_SIGNING_KEY=~/kella-keys/release-key.pem \
  bash deploy/build-release.sh 0.1.2 ./out/kella-0.1.2
sh deploy/verify-bundle.sh ./out/kella-0.1.2 ~/kella-keys/trusted-kella-release.pem
ls -lh out/kella-0.1.2
```

`out/kella-0.1.2`-এ যা থাকবে:
- `kella-images.tar`: api, worker, web, operator-এর image
- agent-এর ফাইল আর `install.sh`
- `central/` ফোল্ডার: compose, Caddyfile, আর backup-এর মতো স্ক্রিপ্টগুলো
- `postgres-runtime-grants.sql`
- `release.json` আর `release.sig` (সাইন)

একই নামের ফোল্ডার আগে থেকে থাকলে স্ক্রিপ্ট বন্ধ হয়ে যাবে। নতুন version নম্বর দাও, অথবা পুরোনো ফোল্ডারটা মুছে ফেলো।

## ধাপ ৮: সার্ভারে নামাও (PC থেকে 103.169.160.240-এ)

```bash
cd /mnt/d/Kella
scp -r ./out/kella-0.1.2 root@103.169.160.240:/opt/
scp ~/kella-keys/trusted-kella-release.pem root@103.169.160.240:/opt/kella-0.1.2/
# শুধু প্রথমবার, গোপন মানগুলো:
scp ~/kella-keys/secrets-103.169.160.240.env root@103.169.160.240:/root/
```

তারপর সার্ভারে:

```bash
ssh root@103.169.160.240
cd /opt/kella-0.1.2
sha256sum -c SHA256SUMS                     # সব লাইনে "OK" আসতে হবে
docker load -i kella-images.tar
docker images | grep -E 'kella-(api|worker|web)' | grep 0.1.2
```

> **অন্য উপায়, GHCR দিয়ে (YoMail-এর মতো):** PC-তে `docker tag kella-api:0.1.2 ghcr.io/devshohag/kella-api:0.1.2` আর `docker push` করো (worker আর web-এর জন্যও)। সার্ভারে `docker login ghcr.io` করে `docker pull` করো। তারপর `docker tag ghcr.io/devshohag/kella-api:0.1.2 kella-api:0.1.2` দিয়ে নাম আগের মতো করে নাও, কারণ compose `kella-api:VERSION` নামটাই খোঁজে। তবে `central/` ফোল্ডার, agent-এর ফাইল আর `SHA256SUMS` তখনো scp দিয়েই নিতে হবে। তাই প্রথম কয়েকবার scp দিয়ে পুরো bundle নেওয়াই সহজ।

## ধাপ ৯: `central.env` বানাও (সার্ভার)

**প্রথমবার:**

```bash
cd /opt/kella-0.1.2/central
umask 077
cp providers.env.example providers.env
cat > central.env <<ENV
KELLA_VERSION=0.1.2
KELLA_STACK_NAME=kella
KELLA_BIND_ADDRESS=127.0.0.1
KELLA_HTTP_PORT=8090
KELLA_HTTPS_PORT=8453
KELLA_DOMAIN=:80
KELLA_PUBLIC_URL=https://kella.meghlycloud.com
KELLA_METRICS_RETENTION=15d
KELLA_PROVIDER_ENV_FILE=./providers.env
$(cat /root/secrets-103.169.160.240.env)
ENV
chmod 600 central.env providers.env
cat central.env | grep -v -E 'PASSWORD|KEY'    # গোপন মান বাদে বাকিগুলো দেখে মিলিয়ে নাও
```

**পরের version-এ:** আগের ফোল্ডার থেকে কপি করে শুধু version বদলাও:

```bash
cp /opt/kella-0.1.1/central/{central.env,providers.env,compose.cgroup.yml} /opt/kella-0.1.2/central/
sed -i 's/^KELLA_VERSION=.*/KELLA_VERSION=0.1.2/' /opt/kella-0.1.2/central/central.env
```

Telegram, SMTP বা AI provider-এর key গুলো `providers.env`-এ বসবে। পরে বসালেও চলবে।

## ধাপ ১০: cgroup আর RAM-এর সীমার ফাইল (সার্ভার, প্রথমবার)

`/opt/kella-0.1.2/central/compose.cgroup.yml`:

```yaml
services:
  postgres: { cgroup_parent: kella.slice, mem_limit: 512m }
  migrate:  { cgroup_parent: kella.slice, mem_limit: 384m }
  roles:    { cgroup_parent: kella.slice, mem_limit: 64m }
  nats:     { cgroup_parent: kella.slice, mem_limit: 192m }
  metrics:
    cgroup_parent: kella.slice
    mem_limit: 256m
    command: ['-retentionPeriod=${KELLA_METRICS_RETENTION:-15d}', '-dedup.minScrapeInterval=1ms', '-memory.allowedPercent=40']
  api:
    cgroup_parent: kella.slice
    mem_limit: 384m
    environment: { DOTNET_gcServer: "0" }
  worker:
    cgroup_parent: kella.slice
    mem_limit: 512m
    environment: { DOTNET_gcServer: "0" }
  web:      { cgroup_parent: kella.slice, mem_limit: 64m }
  gateway:  { cgroup_parent: kella.slice, mem_limit: 128m }
```

কমান্ড ছোট রাখতে একটা shortcut বানাও। নতুন version-এ গেলে শুধু `V` বদলাবে:

```bash
cat >> /root/.bashrc <<'RC'
export KELLA_DIR=/opt/kella-0.1.2/central
alias kdc='docker compose --env-file $KELLA_DIR/central.env -f $KELLA_DIR/compose.yml -f $KELLA_DIR/compose.cgroup.yml'
RC
source /root/.bashrc
kdc config --quiet && echo "compose ঠিক আছে"
```

## ধাপ ১১: Meghly panel-এ জায়গা রাখো আর ডোমেইন যোগ করো

**ক) RAM রাখা:** Panel-এর সেটিংসে সার্ভারের মোট বিক্রি করার মতো RAM থেকে 2 GB কমিয়ে দাও, যাতে panel কাস্টমারদের সেটা না দেয়। সার্ভার 4 GB, Kella-র জন্য 2 GB, তাই panel-এর হাতে থাকবে প্রায় 1.5 GB (বাকিটা OS নেয়)।

**খ) ডোমেইন:** যেটা তোমার সার্ভারে খাটে সেটা করো।

- **Panel থেকে ডোমেইন বা proxy সেট করা যায়:** `kella.meghlycloud.com`-কে reverse proxy হিসেবে যোগ করো। Target হবে `http://127.0.0.1:8090`, SSL চালু রাখো।
- **হাতে nginx:** `/etc/nginx/sites-available/kella.meghlycloud.com` ফাইলে লেখো:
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
  তারপর চালাও:
  ```bash
  ln -sf /etc/nginx/sites-available/kella.meghlycloud.com /etc/nginx/sites-enabled/
  nginx -t && systemctl reload nginx
  certbot --nginx -d kella.meghlycloud.com
  ```
- **Caddy:** Caddyfile-এ যোগ করো `kella.meghlycloud.com { reverse_proxy 127.0.0.1:8090 }`, তারপর `systemctl reload caddy`।

## ধাপ ১২: আপডেটের আগে backup (দ্বিতীয় বার থেকে, প্রতিবার)

```bash
KELLA_CENTRAL_ENV=/opt/kella-0.1.1/central/central.env \
  sh /opt/kella-0.1.1/central/backup.sh /backups/kella-before-0.1.2
ls -lh /backups/kella-before-0.1.2
```

## ধাপ ১৩: চালু করো

**প্রথমবার:**

```bash
kdc up -d
kdc ps -a
```

**আপডেটের সময়:** আগে পুরোনোটা বন্ধ করো, তারপর নতুনটা চালু করো। Stack-এর নাম (`kella`) আর volume আগের মতোই থাকে, তাই ডেটা হারাবে না:

```bash
docker compose --env-file /opt/kella-0.1.1/central/central.env -f /opt/kella-0.1.1/central/compose.yml down
# .bashrc-এ KELLA_DIR=/opt/kella-0.1.2/central করো, তারপর: source /root/.bashrc
kdc up -d
kdc ps -a
```

ঠিক থাকলে `kdc ps -a`-তে দেখাবে:
- `postgres, nats, metrics, api, worker, web, gateway`: **running**। api আর web-এর পাশে **healthy**।
- `migrate, roles`: **exited (0)**। এর মানে ওদের কাজ ঠিকমতো শেষ হয়েছে।

কোনোটায় সমস্যা হলে লগ দেখো: `kdc logs --tail 100 api` (অথবা `worker`, `migrate`, `roles`)।

## ধাপ ১৪: প্রথম Owner বানাও (শুধু প্রথমবার)

```bash
cd $KELLA_DIR
export Kella__OrgAdmin__Actor=ops
read -r -s -p 'Owner password: ' Kella__OrgAdmin__OwnerPassword; echo
export Kella__OrgAdmin__OwnerPassword
kdc run --rm -e Kella__OrgAdmin__Actor -e Kella__OrgAdmin__OwnerPassword \
  migrate org-admin create 'Meghly' owner@meghlycloud.com 'Meghly Owner' en
unset Kella__OrgAdmin__OwnerPassword
```

## ধাপ ১৫: এই সার্ভারেই agent বসাও (শুধু প্রথমবার, পরে update)

1. `https://kella.meghlycloud.com`-এ Owner হিসেবে লগইন করো। **Servers** পেজে গিয়ে একবার ব্যবহারের enrollment key বানাও।
2. তারপর সার্ভারে চালাও:
   ```bash
   cd /opt/kella-0.1.2
   sh ./install.sh --release-public-key ./trusted-kella-release.pem \
     --cloud https://kella.meghlycloud.com --key ENROLLMENT_KEY_এখানে
   sh ./install.sh --diagnostics
   systemctl status kella-agent --no-pager
   journalctl -u kella-agent -n 60 --no-pager
   ```

- Agent **systemd service হিসেবে root দিয়ে চলে, `kella.slice`-এর বাইরে।** এটা ইচ্ছা করেই, কারণ ওকে পুরো সার্ভারের লগ পড়তে হয় আর firewall বদলাতে হয়। RAM নেয় 50 MB-এর কম।
- নতুন agent শুরুতে **dry-run** মোডে থাকে। মানে শুধু দেখে আর জানায়, কাউকে block করে না।
- পরের version-এ agent আপডেট করতে: `sh ./update-agent.sh --release-public-key ./trusted-kella-release.pem`

---

# অংশ গ: পুরো টেস্ট (প্রতিটা deploy-এর পরে)

নিচের প্রতিটা ঘরে টিক দিয়ে যাও। কোনোটা ফেল করলে ধাপ ১৯ (rollback) দেখো।

## ১৬ক. সার্ভারে

- [ ] `kdc ps -a`: ৭টা running, ২টা exited (0)
- [ ] `curl -s http://127.0.0.1:8090/health`: সফল উত্তর আসে
- [ ] `systemd-cgls /kella.slice | head`: Kella-র container গুলো `kella.slice`-এর নিচে দেখায়
- [ ] `systemctl show kella.slice -p MemoryCurrent`: 2 GB-এর অনেক নিচে (সাধারণত 1 থেকে 1.3 GB)
- [ ] `free -h`: "available" 500 MB-এর বেশি
- [ ] Panel-এর অন্য কাস্টমার সাইট আর Meghly Voice আগের মতো খুলছে

## ১৬খ. ব্রাউজারে

- [ ] `https://kella.meghlycloud.com/`: হোম পেজ আসে, SSL ঠিক আছে (তালা চিহ্ন)
- [ ] `/login`: Owner দিয়ে লগইন, TOTP সেটআপ, তারপর `/admin`-এ নিয়ে যায়
- [ ] বাঁ মেনু থেকে Overview: "Attack attempts per hour" গ্রাফ দেখায়
- [ ] **Servers**: 103.169.160.240 "online", heartbeat আসছে
- [ ] **Risk Map**: বাটনে চাপ ছাড়াই চালু, সার্ভারের নোড দেখায় (worker চালু হওয়ার এক-দুই মিনিট পরে)
- [ ] **Mail Guard**: এই সার্ভারে মেইল সার্ভিস থাকলে Postfix/Dovecot ধরা পড়েছে

## ১৬গ. আক্রমণের মতো করে একটা টেস্ট (dry-run অবস্থায়)

অন্য একটা মেশিন থেকে (তোমার PC বা অন্য VPS) ভুল পাসওয়ার্ড দিয়ে কয়েকবার SSH করার চেষ্টা করো:

```bash
for i in $(seq 1 12); do ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no fakeuser@103.169.160.240 exit; done
```

- [ ] কয়েক সেকেন্ডের মধ্যে Overview গ্রাফে failed login বাড়ে
- [ ] **Incidents** পেজে SSH brute-force incident খোলে, attacker IP দেখায়
- [ ] Incident থেকে Risk Map খুললে attacker IP থেকে সার্ভার পর্যন্ত লাইন দেখায়
- [ ] প্রস্তাবিত block action দেখায়, কিন্তু dry-run থাকায় আসলে block হয় না
- [ ] Telegram বা মেইল সেট করা থাকলে alert আসে

> **সাবধান:** এই টেস্ট অফিসের IP থেকে করলে, পরে block চালু করার সময় ওই IP allowlist-এ রাখবে। না হলে নিজেরাই আটকে যাবে।

## ১৬ঘ. Backup ঠিকমতো ফেরত আনা যায় কিনা (মাসে একবার)

```bash
KELLA_CENTRAL_ENV=$KELLA_DIR/central.env sh $KELLA_DIR/backup.sh /backups/kella-test
KELLA_CENTRAL_ENV=$KELLA_DIR/central.env sh $KELLA_DIR/restore-drill.sh /backups/kella-test kella_restore_drill
```

---

# অংশ ঘ: চালু হওয়ার পরের কাজ

## ধাপ ১৭: Block চালু করা (dry-run থেকে আসল)

কয়েকদিন dry-run-এ দেখে নিশ্চিত হলে তবেই block চালু করবে:
1. Allowlist-এ এগুলো রাখো: অফিসের IP, তোমার বাসার IP, মনিটরিং-এর IP, payment gateway, SIP carrier, আর Meghly Voice-এর carrier IP।
2. শুরুতে block-গুলো **হাতে approve করার** মোডে রাখো, নিজে থেকে block হবে না।
3. মনে রেখো, এক সার্ভারে সব থাকায় একটা IP block মানে সব কাস্টমারের জন্য block।

## ধাপ ১৮: নিয়মিত কাজ (cron, সার্ভার)

`crontab -e` চালিয়ে এই লাইনগুলো যোগ করো:

```
KELLA_CENTRAL_ENV=/opt/kella-current/central/central.env
# প্রতি মাসের ১ তারিখে event partition আগে থেকে বানিয়ে রাখা
0 3 1 * *  sh /opt/kella-current/central/prepare-partitions.sh
# প্রতিদিন রাত ২:৩০-এ backup
30 2 * * * sh /opt/kella-current/central/backup.sh /backups/kella-$(date +\%F)
# প্রতিদিন ৪টায় ৭ দিনের পুরোনো backup মুছে ফেলা (সার্ভারের বাইরে কপি রাখা থাকলে)
0 4 * * *  find /backups -maxdepth 1 -name 'kella-*' -mtime +7 -exec rm -rf {} +
```

প্রতিবার deploy-এর পরে `ln -sfn /opt/kella-0.1.2 /opt/kella-current` চালাও, তাহলে cron সবসময় নতুন version ধরবে। Backup অবশ্যই সার্ভারের বাইরে কপি করবে (rsync বা অন্য সার্ভারে)।

পুরোনো ইভেন্ট মোছা: `retention.sh ORG_ID 30 90` প্রথমে চালিয়ে দেখো কী কী মুছবে। নিশ্চিত হলে তারপর `--apply` দিয়ে চালাও।

## ধাপ ১৯: Rollback (নতুন version-এ সমস্যা হলে)

```bash
kdc down
# KELLA_DIR আগের version-এ ফিরিয়ে দাও (/opt/kella-0.1.1/central), তারপর: source /root/.bashrc
kdc up -d
```

- Database-এর গঠন যদি না বদলে থাকে, তাহলে এটুকুই যথেষ্ট।
- বদলে থাকলে ধাপ ১২-এর backup আলাদা database-এ ফেরত আনো, তারপর সেটাতে সরাও। এর নিয়ম [OPERATOR-GUIDE.md](OPERATOR-GUIDE.md)-এর "Central update and rollback" অংশে আছে।
- পুরোনো bundle ফোল্ডার আর backup ততদিন মুছবে না, যতদিন না নতুন version কয়েকদিন ঠিকমতো চলে।

---

# অংশ ঙ: 103.169.160.240 (4 GB RAM)-এ কী কী সমস্যা হতে পারে

**সংক্ষেপে:** চলবে, যদি ধাপ ৪ (swap), ধাপ ৫ (`kella.slice`), ধাপ ১০ (RAM-এর সীমা) আর ধাপ ১১ক (panel-এ 2 GB রাখা) মানো।

### RAM

| Service | সাধারণ সময়ে | সীমা |
|---|---|---|
| postgres | 150–350 MB | 512 MB |
| worker (.NET) | 200–400 MB | 512 MB |
| api (.NET) | 150–300 MB | 384 MB |
| metrics | 80–200 MB | 256 MB |
| nats | 30–80 MB | 192 MB |
| gateway + web | 30–60 MB | 192 MB |
| **Kella মোট** | **প্রায় 1–1.3 GB** | **kella.slice: 2 GB** |
| kella-agent (slice-এর বাইরে) | 50 MB-এর কম | — |

- OS আর Docker নেয় প্রায় 0.5 GB। তাই panel-এর বাকি সব অ্যাপের জন্য থাকে প্রায় 1.5 GB।
- `kella.slice` থাকায় Kella কখনো panel-এর কাস্টমারদের RAM কেড়ে নেবে না। সবচেয়ে খারাপ হলে Kella-র কোনো service নিজে restart হবে, অন্য কারো কিছু হবে না।
- Worker বারবার restart হলে (`kdc ps`-এ RESTARTS দেখো, বা `kdc logs worker`) worker-এর সীমা 768 MB করো, আর `MemoryMax` 2.3G করো।

### ডিস্ক

- আক্রমণ বেশি হলে ইভেন্ট দ্রুত জমে। তাই metrics 15 দিন রাখো, `retention.sh` নিয়মিত চালাও, আর সপ্তাহে একবার `df -h` দেখো।
- ডিস্ক ভরে গেলে Postgres বন্ধ হয়ে যায়, আর একই ডিস্কে থাকা panel-এর সাইটগুলোও বিপদে পড়ে।

### CPU

- সাধারণ সময়ে CPU কম লাগে। প্রতি ১০ মিনিটে Risk Map-এর হিসাব আর বড় আক্রমণের সময় অল্প সময়ের জন্য বাড়ে। `CPUQuota=150%` থাকায় অন্যদের CPU কেড়ে নেবে না।
- Build কখনো এই সার্ভারে বানাবে না, শুধু PC-তে (ধাপ ৭)।

### একই সার্ভার পাহারা দিচ্ছে, আবার নিজেও পাহারায় আছে

- 103.169.160.240 বন্ধ হয়ে গেলে Kella-ও বন্ধ হবে, তখন কেউ alert পাঠাবে না। বাইরে থেকে একটা uptime মনিটর রাখো (যেমন UptimeRobot), যেটা `https://kella.meghlycloud.com/health` আর panel দুটোই দেখবে।
- Block পুরো সার্ভারের জন্য হয়, তাই ধাপ ১৭ ভালো করে মানো।

### কখন Kella-কে আলাদা সার্ভারে নেবে

- `free -h`-এ "available" সবসময় 500 MB-এর কম থাকছে, অথবা swap সবসময় ব্যবহার হচ্ছে।
- Worker বা postgres দিনে কয়েকবার restart হচ্ছে।
- অনেক সার্ভারে (৫টার বেশি) agent বসাতে হচ্ছে, বা প্রতিদিন লাখের বেশি ইভেন্ট আসছে।

এর যেকোনোটা হলে Kella-কে একটা আলাদা ছোট VPS-এ নাও (2 vCPU, 4 GB)। 103.169.160.240-এ তখন শুধু agent থাকবে, যেটা নতুন ঠিকানায় রিপোর্ট পাঠাবে।

---

## এক নজরে প্রতিবারের deploy

```
PC (PowerShell): git push origin main
PC (WSL):        git pull → build-release.sh 0.1.X → verify-bundle.sh
PC (WSL):        scp out/kella-0.1.X → root@103.169.160.240:/opt/
সার্ভার:          sha256sum -c → docker load → central.env কপি করে version বদলাও
সার্ভার:          backup.sh → পুরোনো stack down → KELLA_DIR বদলাও → kdc up -d
সার্ভার:          ln -sfn /opt/kella-0.1.X /opt/kella-current
টেস্ট:            অংশ গ-এর তালিকা ধরে টিক দাও → সমস্যা হলে ধাপ ১৯
```
