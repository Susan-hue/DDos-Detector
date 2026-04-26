import time
import logging
import threading
from collections import deque
from datetime import datetime

logger = logging.getLogger(__name__)

# --- Default thresholds — all overridable via config.yaml ---

# How long the sliding window looks back (seconds)
# Simple: we watch the last 60 seconds of traffic at any moment
WINDOW_SECONDS = 60

# Flag as anomaly if z-score exceeds this value
# z-score of 3.0 = 3 standard deviations above normal
# In statistics this covers 99.7% of normal variation
# Anything beyond it is genuinely unusual
ZSCORE_THRESHOLD = 3.0

# Flag as anomaly if rate exceeds this multiple of the baseline mean
# Catches attacks even before enough data exists for a reliable z-score
# e.g. if mean is 5 req/s and someone sends 25 req/s — that's 5x, flag it
RATE_MULTIPLIER_THRESHOLD = 5.0

# If an IP's error rate (4xx/5xx) is this many times the baseline error rate,
# tighten its detection thresholds automatically
# Simple: someone getting lots of 404s is probably scanning — catch them sooner
ERROR_SURGE_MULTIPLIER = 3.0

# When error surge detected, multiply thresholds by this factor to tighten them
# e.g. normal z-score threshold 3.0 becomes 3.0 * 0.6 = 1.8 (tighter)
ERROR_SURGE_TIGHTEN_FACTOR = 0.6


class Detector:
    def __init__(self, config: dict, baseline, on_ip_anomaly, on_global_anomaly):
        """
        The decision engine — receives every log entry from monitor.py,
        updates sliding windows, calculates z-scores, and fires callbacks
        when anomalies are detected.

        Simple analogy: the security analyst watching CCTV footage.
        They compare what they see right now against what "normal" looks like,
        and call the bouncer (blocker) or manager (notifier) when needed.

        baseline          - Baseline instance, provides effective_mean and stddev
        on_ip_anomaly     - callback fired when a single IP is anomalous
                            receives (ip, rate, zscore, reason)
        on_global_anomaly - callback fired when ALL traffic is anomalous
                            receives (global_rate, zscore)
        """
        cfg = config.get("detector", {})

        self.window_seconds        = cfg.get("window_seconds", WINDOW_SECONDS)
        self.zscore_threshold      = cfg.get("zscore_threshold", ZSCORE_THRESHOLD)
        self.rate_multiplier       = cfg.get("rate_multiplier", RATE_MULTIPLIER_THRESHOLD)
        self.error_surge_multiplier = cfg.get("error_surge_multiplier", ERROR_SURGE_MULTIPLIER)
        self.error_surge_tighten   = cfg.get("error_surge_tighten_factor", ERROR_SURGE_TIGHTEN_FACTOR)

        self.baseline         = baseline
        self.on_ip_anomaly    = on_ip_anomaly
        self.on_global_anomaly = on_global_anomaly

        # Global sliding window — tracks ALL requests regardless of IP
        # Stores the timestamp of each request as a float
        # deque allows fast O(1) eviction from the left (oldest entries)
        # Simple: like a conveyor belt — new items join the right,
        # old items (older than 60s) fall off the left automatically
        self._global_window = deque()

        # Per-IP sliding windows — one deque per unique IP address
        # Structure: {"1.2.3.4": deque([ts1, ts2, ...]), ...}
        # Each deque holds timestamps of that IP's requests in the last 60s
        self._ip_windows = {}

        # Per-IP error windows — tracks 4xx/5xx timestamps per IP
        # Used for error surge detection to tighten thresholds
        # Structure: {"1.2.3.4": deque([ts1, ts2, ...]), ...}
        self._ip_error_windows = {}

        # Set of currently banned IPs
        # We skip processing entries from banned IPs to avoid re-flagging them
        self._banned_ips = set()

        # Thread lock — process_entry() is called from the monitor thread
        # while dashboard reads window sizes from the HTTP server thread
        # Lock prevents data corruption from simultaneous access
        self._lock = threading.Lock()

        logger.info("Detector initialised.")

    def process_entry(self, entry: dict):
        """
        Called by monitor.py for every new log line parsed from Nginx.
        This is the core of the entire detection system.

        Steps on every call:
          1. Extract fields from the log entry dict
          2. Update global and per-IP sliding windows
          3. Record request in baseline
          4. Calculate current request rates
          5. Calculate z-scores against baseline
          6. Check error surge — tighten thresholds if needed
          7. Fire callbacks if anomaly detected

        Simple analogy: like a bouncer checking every person who walks in —
        looks at their behaviour (rate), compares to normal (baseline),
        and decides whether to call security (anomaly callbacks).
        """
        now = time.time()

        # --- Extract fields from the JSON log entry ---
        ip     = entry.get("source_ip", "unknown")
        status = entry.get("status", 0)

        # 4xx = client errors (404, 403 etc), 5xx = server errors
        # Both indicate something abnormal about this request
        is_error = status >= 400

        # Parse the log timestamp — use log time not wall clock time
        # This keeps detection accurate even if we're slightly behind on reads
        try:
            ts_str = entry.get("timestamp", "")
            ts = datetime.fromisoformat(ts_str).timestamp()
        except Exception:
            # If timestamp is malformed, fall back to current time
            ts = now

        with self._lock:
            # --- Update sliding windows ---
            # Must happen before any rate calculations
            self._update_global_window(ts)
            self._update_ip_window(ip, ts, is_error)

            # --- Skip already-banned IPs ---
            # No point re-analysing traffic we're already blocking
            if ip in self._banned_ips:
                return

            # --- Record in baseline ---
            # Baseline learns from every request, including this one
            self.baseline.record_request(ts, is_error)

            # --- Calculate current rates ---
            # Rate = number of entries in the sliding window right now
            # For global: total requests in last 60s across all IPs
            # For per-IP: total requests from this IP in last 60s
            global_rate = len(self._global_window)
            ip_rate     = len(self._ip_windows.get(ip, deque()))

            # --- Get baseline values ---
            stats  = self.baseline.get_stats()

            # Scale mean and stddev from per-second to per-window
            # Baseline stores per-second values (e.g. 5 req/s)
            # Window counts total requests over 60s (e.g. 300 requests)
            # We must compare apples to apples — scale up to window size
            mean   = stats["effective_mean"]   * self.window_seconds
            stddev = stats["effective_stddev"] * self.window_seconds

            # Prevent division by zero — stddev should never be zero
            # but defensive programming means we handle it anyway
            if stddev == 0:
                stddev = 0.5

            # --- Error surge check for this IP ---
            # If this IP has an unusually high error rate, tighten its thresholds
            # so it gets caught sooner than a normal IP would
            ip_zscore_threshold = self.zscore_threshold
            ip_rate_multiplier  = self.rate_multiplier

            error_count = len(self._ip_error_windows.get(ip, deque()))
            error_mean  = stats["error_mean"] * self.window_seconds

            if error_mean > 0 and error_count >= error_mean * self.error_surge_multiplier:
                # This IP is sending far more errors than normal baseline
                # Multiply thresholds by tighten factor (e.g. 0.6) to lower the bar
                ip_zscore_threshold *= self.error_surge_tighten
                ip_rate_multiplier  *= self.error_surge_tighten
                logger.info(
                    f"[DETECTOR] Error surge for {ip}: "
                    f"error_count={error_count} "
                    f"tightened thresholds to zscore<{ip_zscore_threshold:.1f}"
                )

            # --- Per-IP anomaly check ---
            # Z-score formula: (current_value - mean) / stddev
            # Tells us: how many "units of normal variation" is this above average?
            # e.g. z=1.0 means "1 standard deviation above normal" (not unusual)
            #      z=4.0 means "4 standard deviations above normal" (very unusual)
            ip_zscore = (ip_rate - mean) / stddev

            ip_flagged = False
            ip_reason  = ""

            if ip_zscore > ip_zscore_threshold:
                # Statistically very abnormal — z-score fired first
                ip_flagged = True
                ip_reason  = (
                    f"z-score={ip_zscore:.2f} exceeded "
                    f"threshold={ip_zscore_threshold:.1f}"
                )

            elif ip_rate > mean * ip_rate_multiplier:
                # Rate multiplier fired — more than 5x the baseline mean
                # Catches attacks even when baseline is still warming up
                ip_flagged = True
                ip_reason  = (
                    f"rate={ip_rate}req/60s is "
                    f"{ip_rate_multiplier}x baseline mean={mean:.1f}"
                )

            if ip_flagged:
                logger.warning(
                    f"[DETECTOR] IP ANOMALY — {ip} "
                    f"rate={ip_rate}/60s zscore={ip_zscore:.2f} "
                    f"reason={ip_reason}"
                )
                # Mark as banned so we don't re-flag this IP
                self._banned_ips.add(ip)

                # Fire the callback — blocker.ban() will handle iptables
                # This runs synchronously so the ban happens fast
                self.on_ip_anomaly(ip, ip_rate, ip_zscore, ip_reason)

            # --- Global anomaly check ---
            # Same z-score logic but for the entire traffic volume
            # If the whole server is being flooded from many IPs
            global_zscore = (global_rate - mean) / stddev

            global_flagged = False
            global_reason  = ""

            if global_zscore > self.zscore_threshold:
                global_flagged = True
                global_reason  = (
                    f"global z-score={global_zscore:.2f} exceeded "
                    f"threshold={self.zscore_threshold}"
                )

            elif global_rate > mean * self.rate_multiplier:
                global_flagged = True
                global_reason  = (
                    f"global rate={global_rate}req/60s is "
                    f"{self.rate_multiplier}x baseline mean={mean:.1f}"
                )

            if global_flagged:
                logger.warning(
                    f"[DETECTOR] GLOBAL ANOMALY — "
                    f"rate={global_rate}/60s zscore={global_zscore:.2f}"
                )
                # Global anomaly = Slack alert only, no iptables block
                # We can't block the whole internet — alert a human instead
                self.on_global_anomaly(global_rate, global_zscore)

    def _update_global_window(self, ts: float):
        """
        Adds timestamp to the global window and evicts old entries.

        Simple: like a 60-second conveyor belt —
        new timestamps join the right end,
        anything older than 60 seconds falls off the left end.
        The length of the belt at any moment = current global request rate.
        """
        self._global_window.append(ts)

        # Evict entries older than window_seconds from the left
        cutoff = ts - self.window_seconds
        while self._global_window and self._global_window[0] < cutoff:
            self._global_window.popleft()

    def _update_ip_window(self, ip: str, ts: float, is_error: bool):
        """
        Adds timestamp to this IP's personal sliding window.
        Also tracks error timestamps separately for error surge detection.
        Creates new windows automatically for first-time IPs.
        """
        # Initialise windows for IPs we haven't seen before
        if ip not in self._ip_windows:
            self._ip_windows[ip]       = deque()
            self._ip_error_windows[ip] = deque()

        # Add to request window
        self._ip_windows[ip].append(ts)

        # Add to error window only if this was a 4xx or 5xx response
        if is_error:
            self._ip_error_windows[ip].append(ts)

        # Evict old entries from both windows
        cutoff = ts - self.window_seconds

        while self._ip_windows[ip] and self._ip_windows[ip][0] < cutoff:
            self._ip_windows[ip].popleft()

        while self._ip_error_windows[ip] and self._ip_error_windows[ip][0] < cutoff:
            self._ip_error_windows[ip].popleft()

    def get_top_ips(self, n: int = 10) -> list:
        """
        Returns the top N IPs by request count in the current window.
        Used by the dashboard to show the Top 10 Source IPs panel.

        Returns a list of (ip, count) tuples sorted by count descending.
        """
        with self._lock:
            ip_counts = {
                ip: len(window)
                for ip, window in self._ip_windows.items()
            }
            # Sort descending by count, take top N
            sorted_ips = sorted(
                ip_counts.items(),
                key=lambda x: x[1],
                reverse=True
            )
            return sorted_ips[:n]

    def get_global_rate(self) -> int:
        """
        Returns total requests seen in the last 60 seconds.
        Used by the dashboard's Global Req/60s card.
        """
        with self._lock:
            return len(self._global_window)

    def unban_ip(self, ip: str):
        """
        Removes an IP from the banned set.
        Called by unbanner.py when a ban expires.
        After this, the IP can be flagged again if it reoffends.
        """
        with self._lock:
            # discard() is safer than remove() —
            # does nothing if IP isn't in the set instead of raising an error
            self._banned_ips.discard(ip)
        logger.info(f"[DETECTOR] {ip} removed from banned set — monitoring resumed")

    def add_banned_ip(self, ip: str):
        """
        Adds an IP to the banned set without going through detection.
        Used when loading persisted ban state on startup.
        """
        with self._lock:
            self._banned_ips.add(ip)
