# Sentinel — HNG DDoS Detection Engine

A real-time anomaly detection and DDoS mitigation daemon built for HNG Stage 3 DevOps.

## Live URLs

- **Metrics Dashboard:** http://susan-sentinel.duckdns.org:8080
- **Server IP:** 92.4.135.135 (Nextcloud accessible by IP only)
- **GitHub:** https://github.com/Susan-hue/DDos-Detector

---

## Language Choice

Built in **Python** because:
- Built-in `collections.deque` is perfect for sliding windows — O(1) append and pop from both ends
- `threading` module handles concurrent monitor, baseline, unbanner and dashboard threads cleanly
- `http.server` serves the dashboard without extra dependencies
- `subprocess` calls iptables directly — no wrapper libraries needed
- Readable, maintainable, and easy to explain in an interview

---

## How the Sliding Window Works

The sliding window tracks request rates over the last 60 seconds at any point in time.

**Structure:** Each IP gets its own `deque` of timestamps. The global window is another `deque` of all request timestamps regardless of IP.

**Eviction logic:** Every time a new request arrives, its timestamp is appended to the right of the deque. Then we check the left side — any timestamp older than 60 seconds gets popped off. The length of the deque at any moment equals the request rate for that window.
Time: ──────────────────────────────────────►
[old requests fall off left]  [new requests join right]
t-60s                                              now
└──────────── 60 second window ───────────────────┘
len(deque) = current request rate

No rate-limiting libraries used. Pure Python deque with manual timestamp eviction.

---

## How the Baseline Works

The baseline learns what normal traffic looks like over time.

**Window size:** 30 minutes of rolling per-second request counts.

**Recalculation interval:** Every 60 seconds, `baseline.recalculate()` computes mean and standard deviation from the window.

**Hourly slots:** Traffic at 3am differs from 3pm. Each hour's data is stored separately in `_hourly_slots = {hour: [counts]}`. When recalculating, the current hour's data is preferred if it has enough samples (≥30). Otherwise it falls back to the full 30-minute rolling window.

**Floor values:** `floor_mean=1.0` and `floor_stddev=0.5` prevent the baseline from dropping unrealistically low on a quiet server. Without floors, even 3 requests would look like an attack.

**Formula:**
mean   = sum(counts) / len(counts)
stddev = sqrt( sum((x - mean)² ) / n )

---

## How Anomaly Detection Works

Two triggers — whichever fires first wins:

**Trigger 1 — Z-score:**
z = (current_rate - baseline_mean) / baseline_stddev
if z > 3.0 → anomaly
A z-score of 3.0 means the current rate is 3 standard deviations above normal — statistically covers 99.7% of normal variation. Anything beyond it is genuinely unusual.

**Trigger 2 — Rate multiplier:**
if current_rate > 5 × baseline_mean → anomaly
Catches attacks even when the baseline hasn't accumulated enough data for reliable z-scores.

**Error surge:** If an IP's 4xx/5xx rate is 3× the baseline error rate, its detection thresholds are tightened by a factor of 0.6 — catching scanners and probers sooner.

**Per-IP anomaly** → iptables DROP rule + Slack alert within 10 seconds  
**Global anomaly** → Slack alert only (can't block the whole internet)

---

## How iptables Blocks an IP

When the detector flags an IP, `blocker.py` runs:

```bash
iptables -I INPUT 1 -s <ip> -j DROP
```

- `-I INPUT 1` — inserts at the TOP of the INPUT chain, checked before any ACCEPT rules
- `-s <ip>` — matches packets from this source IP
- `-j DROP` — silently discards all packets — the attacker gets no response

The detector container runs with `network_mode: host` and `cap_add: NET_ADMIN` so iptables rules affect the real server firewall, not just the container's internal network.

**Auto-unban backoff schedule:**
1st ban → released after 10 minutes
2nd ban → released after 30 minutes
3rd ban → released after 2 hours
4th ban → permanent

---

## Architecture
[Internet Traffic]
↓
[Nginx container] — reverse proxy, writes JSON logs → HNG-nginx-logs volume
↓
[Nextcloud container] — the protected application
[Detector container] — reads HNG-nginx-logs volume
↓
monitor.py     → tails log file line by line
↓
detector.py    → sliding window + z-score analysis
↓ (anomaly)
┌────────────────────────────┐
│ blocker.py  → iptables     │
│ notifier.py → Slack        │
│ unbanner.py → auto-release │
└────────────────────────────┘
↓
dashboard.py  → live metrics at :8080

---

## Setup Instructions (Fresh VPS to Full Stack)

### 1. Provision a Linux VPS
Minimum 2 vCPU, 2GB RAM. Oracle Linux 9, Ubuntu 22, or any modern distro.

### 2. Install Docker and Docker Compose
```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
```

### 3. Install Git
```bash
sudo dnf install -y git   # Oracle Linux / RHEL
# or
sudo apt install -y git   # Ubuntu / Debian
```

### 4. Clone the repository
```bash
git clone https://github.com/Susan-hue/DDos-Detector.git
cd DDos-Detector
```

### 5. Create config.yaml
```bash
cat > detector/config.yaml << 'CONF'
server_ip: "your.server.ip"
log_path: "/var/log/nginx/hng-access.log"
logging:
  level: "INFO"
slack:
  webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
baseline:
  window_seconds: 1800
  recalc_interval: 60
  min_samples: 30
  floor_mean: 1.0
  floor_stddev: 0.5
detector:
  window_seconds: 60
  zscore_threshold: 3.0
  rate_multiplier: 5.0
  error_surge_multiplier: 3.0
  error_surge_tighten_factor: 0.6
  global_anomaly_cooldown: 60
blocker:
  dry_run: false
dashboard:
  host: "0.0.0.0"
  port: 8080
CONF
```

### 6. Open firewall ports
```bash
sudo firewall-cmd --permanent --add-port=80/tcp
sudo firewall-cmd --permanent --add-port=8080/tcp
sudo firewall-cmd --reload
```

Also open ports 80 and 8080 in your cloud provider's security list.

### 7. Bring up the full stack
```bash
docker compose up -d --build
```

### 8. Verify everything is running
```bash
docker compose ps
docker compose logs detector --tail=20
```

### 9. Access the dashboard
http://your-domain-or-ip:8080

---

## Repository Structure
DDos-Detector/
├── detector/
│   ├── main.py          # entry point — wires all components
│   ├── monitor.py       # tails nginx log in real time
│   ├── baseline.py      # rolling 30-min traffic baseline
│   ├── detector.py      # sliding window + z-score anomaly detection
│   ├── blocker.py       # iptables ban/unban + audit log
│   ├── unbanner.py      # automatic IP release with backoff
│   ├── notifier.py      # Slack webhook alerts
│   ├── dashboard.py     # live metrics web UI
│   ├── requirements.txt # pyyaml, psutil
│   └── Dockerfile
├── nginx/
│   └── nginx.conf       # reverse proxy with JSON access logging
├── docs/
├── screenshots/
├── docker-compose.yml
└── README.md

---

## Blog Post

Read the full beginner-friendly writeup explaining how this was built:

[Link to be added after publishing]

---

## Screenshots

| Screenshot | Description |
|---|---|
| Tool-running.png | Daemon running and processing log lines |
| Ban-slack.png | Slack ban notification |
| Unban-slack.png | Slack unban notification |
| Global-alert-slack.png | Slack global anomaly notification |
| Iptables-banned.png | iptables DROP rule showing blocked IP |
| Audit-log.png | Structured audit log entries |
| Baseline-graph.png | Baseline across hourly slots |
