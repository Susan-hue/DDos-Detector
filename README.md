# Sentinel — HNG DDoS Detection Engine
 
A real-time anomaly detection and DDoS mitigation daemon built for HNG Stage 3 DevOps.
 
## Live URLs
 
- **Metrics Dashboard:** http://susan-sentinel.duckdns.org:8080
- **Server IP:** 35.192.215.212
- **GitHub:** https://github.com/Susan-hue/DDos-Detector
## Language Choice
 
Built in **Python** because the standard library covers everything needed — `collections.deque` for sliding windows, `threading` for concurrency, `http.server` for the dashboard, and `subprocess` for iptables. No unnecessary dependencies.
 
## How the Sliding Window Works
 
Each IP gets its own `deque` of timestamps. The global window is another `deque` of all request timestamps.
 
Every new request appends its timestamp to the right. We then evict anything older than 60 seconds from the left. The length of the deque at any moment equals the current request rate.
 
```
Time: ──────────────────────────────────────►
      [old requests fall off left]   [new joins right]
      t-60s                                        now
      └──────────── 60 second window ─────────────┘
      len(deque) = current request rate
```
 
No rate-limiting libraries used. Pure Python deque with manual timestamp eviction.
 
## How the Baseline Works
 
The baseline maintains a 30-minute rolling window of per-second request counts, recalculated every 60 seconds.
 
**Hourly slots:** Each hour's data is stored separately so 3am traffic is compared against 3am history, not 3pm history. The current hour's slot is preferred if it has at least 30 samples. Otherwise the full 30-minute window is used as a fallback.
 
**Floor values:** `floor_mean=1.0` and `floor_stddev=0.5` prevent the baseline from dropping unrealistically low on a quiet server.
 
**Formula:**
 
```
mean   = sum(counts) / n
stddev = sqrt( sum((x - mean)^2) / n )
```
 
## How Anomaly Detection Works
 
Two triggers — whichever fires first wins:
 
**Z-score trigger:**
 
```
z = (current_rate - mean) / stddev
z > 3.0 → anomaly flagged
```
 
**Rate multiplier trigger:**
 
```
current_rate > 5 × mean → anomaly flagged
```
 
The rate multiplier catches attacks before the baseline has enough data for reliable z-scores.
 
**Error surge:** If an IP's 4xx/5xx rate is 3x the baseline error rate, its thresholds are tightened by 0.6x — catching scanners sooner.
 
- **Per-IP anomaly** → iptables DROP + Slack alert within 10 seconds
- **Global anomaly** → Slack alert only (no block — can't block the whole internet)
## How iptables Blocks an IP
 
```bash
iptables -I INPUT 1 -s <ip> -j DROP
```
 
- `-I INPUT 1` inserts at the TOP of the chain — checked before any ACCEPT rules
- `-j DROP` silently discards all packets from that IP
The detector runs with `network_mode: host` and `cap_add: NET_ADMIN` so rules affect the real server firewall.
 
**Auto-unban backoff:**
 
```
1st ban → 10 minutes
2nd ban → 30 minutes
3rd ban → 2 hours
4th ban → permanent
```
 
## Architecture
 
```
[Internet]
    ↓
[Nginx] → writes JSON logs → HNG-nginx-logs volume
    ↓
[Nextcloud] ← protected application
 
[Detector] → reads HNG-nginx-logs volume
    ↓
monitor.py  → tails log line by line
    ↓
detector.py → z-score + sliding window
    ↓
blocker.py  → iptables ban
notifier.py → Slack alerts
unbanner.py → auto-release
dashboard.py → live UI at :8080
```
 
## Setup Instructions
 
### 1. Provision a Linux VPS
 
Minimum 2 vCPU, 2GB RAM. Oracle Linux 9, Ubuntu 22, or any modern distro.
 
### 2. Install Docker
 
```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
```
 
### 3. Clone the repository
 
```bash
git clone https://github.com/Susan-hue/DDos-Detector.git
cd DDos-Detector
```
 
### 4. Create config.yaml
 
Create `detector/config.yaml` with your Slack webhook and server IP:
 
```yaml
server_ip: "your.server.ip"
log_path: "/var/log/nginx/hng-access.log"
logging:
  level: "INFO"
slack:
  webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK"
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
```
 
### 5. Open firewall ports
 
```bash
sudo firewall-cmd --permanent --add-port=80/tcp
sudo firewall-cmd --permanent --add-port=8080/tcp
sudo firewall-cmd --reload
```
 
### 6. Bring up the stack
 
```bash
docker compose up -d --build
```
 
### 7. Verify
 
```bash
docker compose ps
docker compose logs detector --tail=20
```
 
### 8. Access dashboard
 
```
http://your-domain:8080
```
 
## Repository Structure
 
```
DDos-Detector/
├── detector/
│   ├── main.py
│   ├── monitor.py
│   ├── baseline.py
│   ├── detector.py
│   ├── blocker.py
│   ├── unbanner.py
│   ├── notifier.py
│   ├── dashboard.py
│   ├── requirements.txt
│   └── Dockerfile
├── nginx/
│   └── nginx.conf
├── screenshots/
├── docker-compose.yml
└── README.md
```

## What Each File Does

| File | Responsibility |
|---|---|
| `main.py` | Entry point — creates all components, wires them together, starts all threads |
| `monitor.py` | Tails the Nginx log file line by line in real time, parses JSON, passes each entry to the detector |
| `baseline.py` | Maintains a 30-minute rolling window of traffic, calculates mean and stddev every 60 seconds |
| `detector.py` | Compares current traffic against baseline using z-scores, fires callbacks when anomaly detected |
| `blocker.py` | Adds iptables DROP rules for banned IPs, writes structured audit log entries |
| `unbanner.py` | Schedules automatic IP releases on a backoff schedule (10min → 30min → 2hrs → permanent) |
| `notifier.py` | Sends Slack webhook alerts for ban, unban, and global anomaly events |
| `dashboard.py` | Serves the live metrics web UI at port 8080, refreshes every 3 seconds |
| `config.yaml` | All thresholds and settings — nothing is hardcoded in the Python files |
 
## Blog Post
 
[ https://susan-amechi.hashnode.dev/i-built-a-real-time-ddos-detection-engine-from-scratch-here-s-how-it-works ]
 
## Screenshots
 
| Screenshot | Description |
|---|---|
| Tool-running.png | Daemon running and tailing log file |
| Ban-slack.png | Slack ban notification |
| Unban-slack.png | Slack unban notification |
| Global-alert-slack.png | Slack global anomaly alert |
| Iptables-banned.png | iptables DROP rule |
| Audit-log.png | Structured audit log |
| Baseline-graph.png | Hourly baseline comparison |
 




















