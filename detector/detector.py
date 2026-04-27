import time
import logging
import threading
from collections import deque
from datetime import datetime

logger = logging.getLogger(__name__)

WINDOW_SECONDS = 60
ZSCORE_THRESHOLD = 3.0
RATE_MULTIPLIER_THRESHOLD = 5.0
ERROR_SURGE_MULTIPLIER = 3.0
ERROR_SURGE_TIGHTEN_FACTOR = 0.6

# How long to wait before firing another global anomaly alert
# Prevents audit log spam during sustained attacks
GLOBAL_ANOMALY_COOLDOWN = 60


class Detector:
    def __init__(self, config: dict, baseline, on_ip_anomaly, on_global_anomaly):
        cfg = config.get("detector", {})

        self.window_seconds         = cfg.get("window_seconds", WINDOW_SECONDS)
        self.zscore_threshold       = cfg.get("zscore_threshold", ZSCORE_THRESHOLD)
        self.rate_multiplier        = cfg.get("rate_multiplier", RATE_MULTIPLIER_THRESHOLD)
        self.error_surge_multiplier = cfg.get("error_surge_multiplier", ERROR_SURGE_MULTIPLIER)
        self.error_surge_tighten    = cfg.get("error_surge_tighten_factor", ERROR_SURGE_TIGHTEN_FACTOR)
        self.global_anomaly_cooldown = cfg.get("global_anomaly_cooldown", GLOBAL_ANOMALY_COOLDOWN)

        self.baseline          = baseline
        self.on_ip_anomaly     = on_ip_anomaly
        self.on_global_anomaly = on_global_anomaly

        self._global_window    = deque()
        self._ip_windows       = {}
        self._ip_error_windows = {}
        self._banned_ips       = set()

        # Cooldown tracker — stores timestamp of last global anomaly alert
        # so we don't fire again until cooldown period has passed
        self._last_global_alert = 0

        self._lock = threading.Lock()

        logger.info("Detector initialised.")

    def process_entry(self, entry: dict):
        now = time.time()

        ip     = entry.get("source_ip", "unknown")
        status = entry.get("status", 0)
        is_error = status >= 400

        try:
            ts_str = entry.get("timestamp", "")
            ts = datetime.fromisoformat(ts_str).timestamp()
        except Exception:
            ts = now

        with self._lock:
            self._update_global_window(ts)
            self._update_ip_window(ip, ts, is_error)

            if ip in self._banned_ips:
                return

            self.baseline.record_request(ts, is_error)

            global_rate = len(self._global_window)
            ip_rate     = len(self._ip_windows.get(ip, deque()))

            stats  = self.baseline.get_stats()
            mean   = stats["effective_mean"]   * self.window_seconds
            stddev = stats["effective_stddev"] * self.window_seconds

            if stddev == 0:
                stddev = 0.5

            # --- Error surge check ---
            ip_zscore_threshold = self.zscore_threshold
            ip_rate_multiplier  = self.rate_multiplier

            error_count = len(self._ip_error_windows.get(ip, deque()))
            error_mean  = stats["error_mean"] * self.window_seconds

            if error_mean > 0 and error_count >= error_mean * self.error_surge_multiplier:
                ip_zscore_threshold *= self.error_surge_tighten
                ip_rate_multiplier  *= self.error_surge_tighten
                logger.info(
                    f"[DETECTOR] Error surge for {ip}: "
                    f"tightened thresholds to zscore<{ip_zscore_threshold:.1f}"
                )

            # --- Per-IP anomaly check ---
            # z-score = (current - mean) / stddev
            # measures how many standard deviations above normal this IP is
            ip_zscore = (ip_rate - mean) / stddev

            ip_flagged = False
            ip_reason  = ""

            if ip_zscore > ip_zscore_threshold:
                ip_flagged = True
                ip_reason  = (
                    f"z-score={ip_zscore:.2f} exceeded "
                    f"threshold={ip_zscore_threshold:.1f}"
                )
            elif ip_rate > mean * ip_rate_multiplier:
                ip_flagged = True
                ip_reason  = (
                    f"rate={ip_rate}req/60s is "
                    f"{ip_rate_multiplier}x baseline mean={mean:.1f}"
                )

            if ip_flagged:
                logger.warning(
                    f"[DETECTOR] IP ANOMALY — {ip} "
                    f"rate={ip_rate}/60s zscore={ip_zscore:.2f}"
                )
                self._banned_ips.add(ip)
                self.on_ip_anomaly(ip, ip_rate, ip_zscore, ip_reason)

            # --- Global anomaly check with cooldown ---
            # Only fire if cooldown period has passed since last alert
            # Prevents audit log spam during sustained attacks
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
                # Check cooldown — only alert if enough time has passed
                elapsed = now - self._last_global_alert
                if elapsed >= self.global_anomaly_cooldown:
                    self._last_global_alert = now
                    logger.warning(
                        f"[DETECTOR] GLOBAL ANOMALY — "
                        f"rate={global_rate}/60s zscore={global_zscore:.2f}"
                    )
                    self.on_global_anomaly(global_rate, global_zscore)
                else:
                    # Still in cooldown — log silently without firing callback
                    logger.debug(
                        f"[DETECTOR] Global anomaly suppressed "
                        f"(cooldown {elapsed:.0f}s/{self.global_anomaly_cooldown}s)"
                    )

    def _update_global_window(self, ts: float):
        """
        Adds timestamp to global window and evicts entries older than window_seconds.
        Simple: conveyor belt — new items join right, old items fall off left.
        """
        self._global_window.append(ts)
        cutoff = ts - self.window_seconds
        while self._global_window and self._global_window[0] < cutoff:
            self._global_window.popleft()

    def _update_ip_window(self, ip: str, ts: float, is_error: bool):
        """
        Adds timestamp to this IP's sliding window.
        Creates new windows for first-time IPs automatically.
        """
        if ip not in self._ip_windows:
            self._ip_windows[ip]       = deque()
            self._ip_error_windows[ip] = deque()

        self._ip_windows[ip].append(ts)

        if is_error:
            self._ip_error_windows[ip].append(ts)

        cutoff = ts - self.window_seconds

        while self._ip_windows[ip] and self._ip_windows[ip][0] < cutoff:
            self._ip_windows[ip].popleft()

        while self._ip_error_windows[ip] and self._ip_error_windows[ip][0] < cutoff:
            self._ip_error_windows[ip].popleft()

    def get_top_ips(self, n: int = 10) -> list:
        """Returns top N IPs by request count. Used by dashboard."""
        with self._lock:
            ip_counts = {ip: len(w) for ip, w in self._ip_windows.items()}
            return sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def get_global_rate(self) -> int:
        """Returns total requests in last 60 seconds. Used by dashboard."""
        with self._lock:
            return len(self._global_window)

    def unban_ip(self, ip: str):
        """Removes IP from banned set. Called by unbanner on ban expiry."""
        with self._lock:
            self._banned_ips.discard(ip)
        logger.info(f"[DETECTOR] {ip} removed from banned set — monitoring resumed")

    def add_banned_ip(self, ip: str):
        """Adds IP to banned set without detection. Used on startup."""
        with self._lock:
            self._banned_ips.add(ip)
