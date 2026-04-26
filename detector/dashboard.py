import time
import logging
import threading
import psutil
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinel — HNG DDoS Detector</title>
<link href="https://fonts.googleapis.com/css2?family=Oswald:wght@500;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{background:#080b0f;min-height:100vh;padding:0}
  .w{background:#080b0f;min-height:100vh;font-family:'JetBrains Mono',monospace;color:#8a9ab0;font-size:12px}
  .hdr{background:#0c1018;border-bottom:1px solid #151d28;padding:14px 20px;display:flex;align-items:center;justify-content:space-between}
  .brand{font-family:'Oswald',sans-serif;font-size:24px;font-weight:700;color:#e0eeff;letter-spacing:3px;text-transform:uppercase}
  .brand sub{font-size:9px;color:#2a3a50;letter-spacing:3px;display:block;margin-top:-3px;font-family:'JetBrains Mono',monospace;font-weight:400;text-transform:uppercase}
  .badges{display:flex;gap:8px;align-items:center}
  .live-b{display:flex;align-items:center;gap:5px;background:rgba(255,45,85,0.08);border:1px solid rgba(255,45,85,0.25);border-radius:3px;padding:3px 9px;font-size:9px;color:#ff2d55;font-weight:600;letter-spacing:2px}
  .dot{width:5px;height:5px;background:#ff2d55;border-radius:50%;animation:p 1.5s infinite}
  @keyframes p{0%,100%{opacity:1}50%{opacity:0.2}}
  .node-b{font-size:9px;color:#2a3a50;letter-spacing:1px;padding:3px 9px;border:1px solid #151d28;border-radius:3px}
  .hdr-r{text-align:right;font-size:11px;color:#2a3a50;line-height:1.8}
  .hdr-r strong{color:#8a9ab0;font-size:13px}
  .strip{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#151d28;border-bottom:1px solid #151d28}
  .si{background:#0c1018;padding:10px 16px;display:flex;align-items:center;gap:8px;border-right:1px solid #151d28}
  .si:last-child{border-right:none}
  .si-dot{width:6px;height:6px;border-radius:50%}
  .si-dot.g{background:#00e87a}
  .si-dot.r{background:#ff2d55}
  .si-dot.a{background:#ffaa00}
  .si-dot.b{background:#3d8eff}
  .si-label{font-family:'Oswald',sans-serif;font-size:10px;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;color:#2a3a50}
  .body{padding:16px;background:#080b0f}
  .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}
  .card{background:#0c1018;border:1px solid #151d28;border-radius:6px;padding:14px 16px;position:relative;overflow:hidden}
  .card::after{content:'';position:absolute;top:0;left:0;bottom:0;width:2px}
  .card.r::after{background:#ff2d55}
  .card.a::after{background:#ffaa00}
  .card.g::after{background:#00e87a}
  .card.b::after{background:#3d8eff}
  .clabel{font-size:9px;letter-spacing:2px;text-transform:uppercase;color:#2a3a50;margin-bottom:8px;font-family:'Oswald',sans-serif;font-weight:600}
  .cval{font-family:'Oswald',sans-serif;font-size:30px;font-weight:700;line-height:1;margin-bottom:3px}
  .card.r .cval{color:#ff2d55}
  .card.a .cval{color:#ffaa00}
  .card.g .cval{color:#00e87a}
  .card.b .cval{color:#3d8eff}
  .csub{font-size:10px;color:#2a3a50}
  .cols{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px}
  .panel{background:#0c1018;border:1px solid #151d28;border-radius:6px;overflow:hidden}
  .ph{padding:10px 16px;border-bottom:1px solid #151d28;display:flex;justify-content:space-between;align-items:center}
  .pt{font-family:'Oswald',sans-serif;font-size:10px;font-weight:600;letter-spacing:2px;text-transform:uppercase;color:#2a3a50}
  .pc{font-size:10px;color:#2a3a50;background:#080b0f;border:1px solid #151d28;padding:1px 7px;border-radius:3px}
  table{width:100%;border-collapse:collapse}
  th{font-size:9px;letter-spacing:1.5px;text-transform:uppercase;color:#1e2d3d;padding:8px 16px;text-align:left;border-bottom:1px solid #151d28;font-weight:600;font-family:'Oswald',sans-serif}
  td{padding:8px 16px;font-size:11px;border-bottom:1px solid rgba(21,29,40,0.8);vertical-align:middle}
  tr:last-child td{border-bottom:none}
  tr:hover td{background:rgba(255,255,255,0.01)}
  .rank{color:#1e2d3d;width:18px}
  .ipc{color:#c8d8e8;font-weight:600}
  .ipc.banned{color:#ff2d55}
  .bc{display:flex;align-items:center;gap:8px}
  .bt{flex:1;height:2px;background:#151d28;border-radius:1px;overflow:hidden}
  .bf{height:100%;border-radius:1px;background:#3d8eff;transition:width 0.5s ease}
  .bf.ban{background:#ff2d55}
  .bn{font-size:10px;color:#8a9ab0;min-width:24px;text-align:right}
  .ban-ip{color:#ff2d55;font-weight:600}
  .ban-t{color:#ffaa00;font-size:10px}
  .perm{color:#ff2d55;font-size:10px}
  .ban-pill{font-size:9px;background:rgba(255,45,85,0.08);border:1px solid rgba(255,45,85,0.2);color:#ff2d55;padding:1px 6px;border-radius:2px;letter-spacing:0.5px}
  .empty{padding:24px 16px;text-align:center;color:#1e2d3d;font-size:11px;line-height:2}
  .row3{display:grid;grid-template-columns:2fr 1fr;gap:10px;margin-bottom:14px}
  .b4{display:grid;grid-template-columns:1fr 1fr;gap:1px;background:#151d28}
  .bcell{background:#0c1018;padding:14px 16px}
  .blab{font-size:9px;letter-spacing:1.5px;text-transform:uppercase;color:#1e2d3d;margin-bottom:6px;font-family:'Oswald',sans-serif;font-weight:600}
  .bval{font-family:'Oswald',sans-serif;font-size:22px;font-weight:700}
  .bunit{font-size:9px;color:#1e2d3d;margin-top:3px}
  .srow{display:flex;align-items:center;justify-content:space-between;padding:11px 16px;border-bottom:1px solid #151d28}
  .srow:last-child{border-bottom:none}
  .slab{font-size:11px;color:#2a3a50}
  .sr{display:flex;align-items:center;gap:8px}
  .sv{font-size:12px;font-weight:600;color:#c8d8e8;min-width:34px;text-align:right}
  .sbar{width:64px;height:2px;background:#151d28;border-radius:1px;overflow:hidden}
  .sbf{height:100%;border-radius:1px;transition:width 1s ease;background:#3d8eff}
  .sbf.w{background:#ffaa00}
  .sbf.d{background:#ff2d55}
  .ok{color:#00e87a;font-family:'Oswald',sans-serif;font-size:11px;font-weight:600;letter-spacing:1px}
  .ok-b{color:#3d8eff;font-family:'Oswald',sans-serif;font-size:11px;font-weight:600;letter-spacing:1px}
  .foot{padding:10px 20px;border-top:1px solid #151d28;background:#0c1018;display:flex;justify-content:space-between;font-size:10px;color:#1e2d3d}
  .foot span span{color:#3d8eff}
</style>
</head>
<body>
<div class="w">

  <div class="hdr">
    <div>
      <div class="brand">Sentinel<sub>HNG / DDoS Detection Engine</sub></div>
    </div>
    <div class="badges">
      <div class="live-b"><div class="dot"></div>LIVE</div>
      <div class="node-b" id="node-ip">---.---.---.---</div>
    </div>
    <div class="hdr-r"><strong id="clk">--:--:-- UTC</strong><br>Uptime: <span id="uptime">--</span></div>
  </div>

  <div class="strip">
    <div class="si"><div class="si-dot g"></div><span class="si-label">Engine Active</span></div>
    <div class="si"><div class="si-dot b"></div><span class="si-label">Log Monitoring</span></div>
    <div class="si"><div class="si-dot g" id="slack-dot"></div><span class="si-label">Slack Online</span></div>
    <div class="si"><div class="si-dot r"></div><span class="si-label" id="strip-blocked">0 IPs Blocked</span></div>
  </div>

  <div class="body">

    <div class="cards">
      <div class="card r">
        <div class="clabel">Blocked IPs</div>
        <div class="cval" id="banned-count">0</div>
        <div class="csub">active iptables rules</div>
      </div>
      <div class="card a">
        <div class="clabel">Global Req / 60s</div>
        <div class="cval" id="global-rate">0</div>
        <div class="csub">sliding window count</div>
      </div>
      <div class="card g">
        <div class="clabel">Baseline Mean</div>
        <div class="cval" id="mean-val">--</div>
        <div class="csub">req / s effective</div>
      </div>
      <div class="card b">
        <div class="clabel">Std Deviation</div>
        <div class="cval" id="stddev-val">--</div>
        <div class="csub">normal variance</div>
      </div>
    </div>

    <div class="cols">
      <div class="panel">
        <div class="ph">
          <span class="pt">Top Source IPs</span>
          <span class="pc" id="ip-count">0 active</span>
        </div>
        <table>
          <thead><tr><th>#</th><th>Address</th><th>Req / 60s</th></tr></thead>
          <tbody id="tip-body">
            <tr><td colspan="3"><div class="empty">Waiting for traffic...</div></td></tr>
          </tbody>
        </table>
      </div>

      <div class="panel">
        <div class="ph">
          <span class="pt">Blocked IPs</span>
          <span class="pc" id="ban-count-badge">0 blocked</span>
        </div>
        <table>
          <thead><tr><th>Address</th><th>Releases</th><th>No.</th></tr></thead>
          <tbody id="banned-body">
            <tr><td colspan="3"><div class="empty">No active bans</div></td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="row3">
      <div class="panel">
        <div class="ph">
          <span class="pt">Baseline Intelligence</span>
          <span class="pc" id="window-size">0 samples</span>
        </div>
        <div class="b4">
          <div class="bcell">
            <div class="blab">Effective Mean</div>
            <div class="bval" style="color:#00e87a" id="b-mean">--</div>
            <div class="bunit">requests / second</div>
          </div>
          <div class="bcell">
            <div class="blab">Std Deviation</div>
            <div class="bval" style="color:#00e87a" id="b-stddev">--</div>
            <div class="bunit">normal variance</div>
          </div>
          <div class="bcell">
            <div class="blab">Error Rate Mean</div>
            <div class="bval" style="color:#ffaa00" id="b-error-mean">--</div>
            <div class="bunit">errors / second</div>
          </div>
          <div class="bcell">
            <div class="blab">Hourly Slots</div>
            <div class="bval" style="color:#3d8eff" id="b-hours">--</div>
            <div class="bunit">hours learned</div>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="ph"><span class="pt">System</span></div>
        <div class="srow">
          <span class="slab">CPU</span>
          <div class="sr">
            <div class="sbar"><div class="sbf w" id="cpu-bar" style="width:0%"></div></div>
            <span class="sv" id="cpu-val">0%</span>
          </div>
        </div>
        <div class="srow">
          <span class="slab">Memory</span>
          <div class="sr">
            <div class="sbar"><div class="sbf" id="mem-bar" style="width:0%"></div></div>
            <span class="sv" id="mem-val">0%</span>
          </div>
        </div>
        <div class="srow">
          <span class="slab">Detector</span>
          <div class="sr"><span class="ok">RUNNING</span></div>
        </div>
        <div class="srow">
          <span class="slab">Iptables</span>
          <div class="sr"><span class="ok-b">ACTIVE</span></div>
        </div>
      </div>
    </div>

  </div>

  <div class="foot">
    <span>Sentinel v1.0 — HNG Stage 3 DevOps</span>
    <span>Auto-refresh every <span>3s</span></span>
    <span>Updated: <span id="last-update">--</span></span>
  </div>

</div>

<script>
  function formatSeconds(s){
    if(s===null||s===undefined)return'permanent';
    s=parseInt(s);
    if(s>=3600)return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m';
    if(s>=60)return Math.floor(s/60)+'m '+(s%60)+'s';
    return s+'s';
  }

  function formatUptime(s){
    const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
    return h+'h '+m+'m '+sec+'s';
  }

  function setBar(barEl,pct){
    barEl.style.width=pct+'%';
    barEl.classList.remove('w','d');
    if(pct>85)barEl.classList.add('d');
    else if(pct>60)barEl.classList.add('w');
  }

  function tick(){
    const n=new Date();
    document.getElementById('clk').textContent=n.toUTCString().slice(17,25)+' UTC';
    document.getElementById('last-update').textContent=n.toISOString().slice(11,19)+' UTC';
  }

  async function refresh(){
    try{
      const res=await fetch('/api/metrics');
      if(!res.ok)return;
      const d=await res.json();

      // Header
      if(d.server_ip)document.getElementById('node-ip').textContent=d.server_ip;
      if(d.uptime_seconds!==undefined)document.getElementById('uptime').textContent=formatUptime(d.uptime_seconds);

      // Status strip
      document.getElementById('strip-blocked').textContent=(d.banned_count||0)+' IPs Blocked';

      // Stat cards
      document.getElementById('banned-count').textContent=d.banned_count||0;
      document.getElementById('global-rate').textContent=d.global_rate||0;
      document.getElementById('mean-val').textContent=d.effective_mean||'--';
      document.getElementById('stddev-val').textContent=d.effective_stddev||'--';

      // Baseline panel
      document.getElementById('b-mean').textContent=d.effective_mean||'--';
      document.getElementById('b-stddev').textContent=d.effective_stddev||'--';
      document.getElementById('b-error-mean').textContent=d.error_mean||'--';
      document.getElementById('b-hours').textContent=(d.hourly_slots||[]).length;
      document.getElementById('window-size').textContent=(d.window_size||0)+' samples';

      // System
      const cpu=d.cpu_percent||0,mem=d.mem_percent||0;
      document.getElementById('cpu-val').textContent=cpu+'%';
      document.getElementById('mem-val').textContent=mem+'%';
      setBar(document.getElementById('cpu-bar'),cpu);
      setBar(document.getElementById('mem-bar'),mem);

      // Top IPs
      const tipBody=document.getElementById('tip-body');
      const bannedSet=new Set(d.banned_ips||[]);
      document.getElementById('ip-count').textContent=(d.top_ips||[]).length+' active';
      if(d.top_ips&&d.top_ips.length>0){
        const maxR=d.top_ips[0][1]||1;
        tipBody.innerHTML=d.top_ips.map(([ip,count],i)=>{
          const b=bannedSet.has(ip);
          const pct=Math.round(count/maxR*100);
          return `<tr>
            <td class="rank">${i+1}</td>
            <td class="ipc${b?' banned':''}">${ip}</td>
            <td><div class="bc">
              <div class="bt"><div class="bf${b?' ban':''}" style="width:${pct}%"></div></div>
              <span class="bn">${count}</span>
            </div></td>
          </tr>`;
        }).join('');
      } else {
        tipBody.innerHTML='<tr><td colspan="3"><div class="empty">Waiting for traffic...</div></td></tr>';
      }

      // Banned IPs
      const banBody=document.getElementById('banned-body');
      const pending=d.pending_unbans||{};
      const banKeys=Object.keys(pending);
      document.getElementById('ban-count-badge').textContent=banKeys.length+' blocked';
      if(banKeys.length>0){
        banBody.innerHTML=banKeys.map(ip=>{
          const info=pending[ip];
          const isPerm=info.seconds_remaining===null;
          return `<tr>
            <td class="ban-ip">${ip}</td>
            <td class="${isPerm?'perm':'ban-t'}">${formatSeconds(info.seconds_remaining)}</td>
            <td><span class="ban-pill">BAN ${info.ban_number}</span></td>
          </tr>`;
        }).join('');
      } else {
        banBody.innerHTML='<tr><td colspan="3"><div class="empty">No active bans</div></td></tr>';
      }

    }catch(e){
      console.warn('Metrics fetch failed:',e);
    }
  }

  tick();setInterval(tick,1000);
  refresh();setInterval(refresh,3000);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    """
    Handles incoming HTTP requests to the dashboard server.
    Two routes:
      GET /            -> serves the full HTML dashboard page
      GET /api/metrics -> serves live JSON data, fetched every 3s by the page

    Simple analogy: a waiter who brings the menu once (HTML),
    then brings fresh food updates every 3 seconds (JSON).
    """

    def log_message(self, format, *args):
        # Silence default HTTP logging — our logger handles it
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self._serve_html()
        elif path == "/api/metrics":
            self._serve_metrics()
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_html(self):
        """Serves the main dashboard HTML page."""
        content = DASHBOARD_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", len(content))
        self.end_headers()
        self.wfile.write(content)

    def _serve_metrics(self):
        """
        Builds and serves a JSON snapshot of all live metrics.
        Called every 3 seconds by the dashboard's JavaScript fetch().

        Pulls data from:
          - detector  -> global rate, top IPs, banned IPs
          - baseline  -> mean, stddev, window size, hourly slots
          - unbanner  -> pending unbans with time remaining
          - blocker   -> current banned IP set
          - psutil    -> CPU and memory usage
        """
        import json

        state = self.server.app_state

        try:
            detector   = state.get("detector")
            baseline   = state.get("baseline")
            unbanner   = state.get("unbanner")
            blocker    = state.get("blocker")
            start_time = state.get("start_time", time.time())
            server_ip  = state.get("server_ip", "")

            b_stats  = baseline.get_stats() if baseline else {}
            top_ips  = detector.get_top_ips(10) if detector else []
            banned   = list(blocker.get_banned_ips()) if blocker else []
            pending  = unbanner.get_pending_unbans() if unbanner else {}
            cpu      = psutil.cpu_percent(interval=None)
            mem      = psutil.virtual_memory().percent

            metrics = {
                "server_ip":        server_ip,
                "global_rate":      detector.get_global_rate() if detector else 0,
                "top_ips":          top_ips,
                "banned_ips":       banned,
                "banned_count":     len(banned),
                "pending_unbans":   pending,
                "effective_mean":   b_stats.get("effective_mean", 0),
                "effective_stddev": b_stats.get("effective_stddev", 0),
                "error_mean":       b_stats.get("error_mean", 0),
                "window_size":      b_stats.get("window_size", 0),
                "hourly_slots":     b_stats.get("hourly_slots", []),
                "cpu_percent":      cpu,
                "mem_percent":      mem,
                "uptime_seconds":   int(time.time() - start_time),
            }

            payload = json.dumps(metrics).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", len(payload))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(payload)

        except Exception as e:
            logger.error(f"[DASHBOARD] Error building metrics: {e}")
            self.send_response(500)
            self.end_headers()


class Dashboard:
    def __init__(self, config: dict):
        """
        Reads host and port from config.yaml and sets up the HTTP server.

        Simple analogy: the dashboard is the big screen on the wall
        of a security operations centre. Anyone who can reach the
        server's domain on the dashboard port can watch it live.
        """
        cfg = config.get("dashboard", {})

        # 0.0.0.0 means listen on ALL network interfaces
        # so anyone reaching the server's IP/domain can see the dashboard
        self.host = cfg.get("host", "0.0.0.0")
        self.port = cfg.get("port", 8080)

        # Shared state dict — main.py injects live component references here
        # so the dashboard handler can read from them on every /api/metrics call
        self.app_state = {"start_time": time.time()}

        self._server = None
        self._thread = None

        logger.info(f"[DASHBOARD] Initialised on {self.host}:{self.port}")

    def start(self):
        """
        Starts the HTTP server on a background daemon thread.
        Daemon thread means it exits automatically when main.py exits.
        """
        self._server = HTTPServer((self.host, self.port), DashboardHandler)

        # Give the handler access to app_state via the server object
        # This is how the handler reads live data without importing anything
        self._server.app_state = self.app_state

        self._thread = threading.Thread(
            target=self._server.serve_forever,
            daemon=True,
            name="dashboard-server"
        )
        self._thread.start()

        logger.info(f"[DASHBOARD] Live at http://{self.host}:{self.port}")

    def stop(self):
        """Shuts down the HTTP server cleanly on exit."""
        if self._server:
            self._server.shutdown()
            logger.info("[DASHBOARD] Server stopped.")

    def set_state(self, key: str, value):
        """
        Injects a live component reference into the dashboard's state.
        Called by main.py after all components are created.

        Simple: main.py gives the dashboard a direct line to each
        component so it can read their live data on every request.

        e.g. dashboard.set_state("detector", detector_instance)
        """
        self.app_state[key] = value
