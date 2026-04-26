import time
import math
import logging
import threading
from collections import deque
from datetime import datetime

logger = logging.getLogger(__name__)

# --- Default constants — all overridable via config.yaml ---

# How far back we look when computing "normal" traffic
BASELINE_WINDOW_SECONDS = 1800   # 30 minutes

# How often we recalculate mean and stddev
RECALC_INTERVAL_SECONDS = 60    # every 60 seconds

# Minimum number of data points before we trust the baseline
MIN_SAMPLES_FOR_BASELINE = 30

# Floor values — prevent baseline from being unrealistically low
# on a brand new or very quiet server
BASELINE_FLOOR_MEAN = 1.0        # never below 1 req/s
BASELINE_FLOOR_STDDEV = 0.5      # never below 0.5


class Baseline:
    def __init__(self, config: dict):
        # Pull baseline settings from config.yaml, fall back to constants above
        cfg = config.get("baseline", {})

        self.window_seconds = cfg.get("window_seconds", BASELINE_WINDOW_SECONDS)
        self.recalc_interval = cfg.get("recalc_interval", RECALC_INTERVAL_SECONDS)
        self.min_samples = cfg.get("min_samples", MIN_SAMPLES_FOR_BASELINE)
        self.floor_mean = cfg.get("floor_mean", BASELINE_FLOOR_MEAN)
        self.floor_stddev = cfg.get("floor_stddev", BASELINE_FLOOR_STDDEV)

        # Rolling window stores (timestamp, count) tuples
        # e.g. [(1714000001, 5), (1714000002, 3), ...]
        # We use a plain deque (no maxlen) so we can evict by time, not count
        self._window = deque()

        # Tracks requests within the current second
        # When the second changes, we flush this into the window
        self._current_second = int(time.time())
        self._current_count = 0

        # Per-hour baseline slots: {hour: [per-second counts]}
        # Lets us compare 3am traffic against 3am history, not 3pm history
        # e.g. {14: [5, 3, 7], 3: [1, 0, 2]}
        self._hourly_slots = {}

        # The values the detector actually uses to compute z-scores
        # Start at floor values until we have enough real data
        self.effective_mean = self.floor_mean
        self.effective_stddev = self.floor_stddev

        # Separate tracking for error rate baseline (4xx/5xx)
        # Used to tighten thresholds when error rate surges
        self.error_mean = 0.0
        self.error_stddev = self.floor_stddev

        # Thread lock — monitor writes to baseline, detector reads from it
        # simultaneously. Lock prevents data corruption from race conditions.
        self._lock = threading.Lock()

        logger.info("Baseline initialised.")

    def record_request(self, timestamp: float, is_error: bool = False):
        """
        Called for every incoming log entry from monitor.py.
        Buckets requests into per-second counts.

        Simple: like a tally counter — every request in the same
        second adds 1. When the second changes, we save the tally
        and start a new one.
        """
        second = int(timestamp)

        with self._lock:
            if second == self._current_second:
                # Same second — just keep counting
                self._current_count += 1
            else:
                # New second started — save the completed second's count
                # then reset the counter for the new second
                self._flush_current_second()
                self._current_second = second
                self._current_count = 1

    def _flush_current_second(self):
        """
        Saves the just-completed second's count into:
        1. The rolling 30-minute window
        2. The appropriate hourly slot

        Also evicts data older than the window size from the rolling window.
        """
        ts = self._current_second
        count = self._current_count

        # Append this second's data to the rolling window
        self._window.append((ts, count))

        # Evict entries older than window_seconds (30 minutes)
        # We pop from the LEFT (oldest) until everything remaining is recent
        # This is the "sliding" in sliding window — old data falls off
        cutoff = ts - self.window_seconds
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()

        # File this count under the correct hour of day
        hour = datetime.fromtimestamp(ts).hour
        if hour not in self._hourly_slots:
            self._hourly_slots[hour] = []
        self._hourly_slots[hour].append(count)

    def recalculate(self):
        """
        Recomputes effective_mean and effective_stddev.
        Called every 60 seconds by a background thread in main.py.

        Priority order for data source:
        1. Current hour's slot (if enough samples) — most relevant
        2. Full 30-minute rolling window — broader fallback
        3. Floor values — if we simply don't have enough data yet

        Simple analogy: prefer today's rush hour data over all-day averages
        when deciding if current traffic is unusual for this time of day.
        """
        with self._lock:
            current_hour = datetime.now().hour
            hourly = self._hourly_slots.get(current_hour, [])

            # Prefer current hour's data if we have enough samples
            if len(hourly) >= self.min_samples:
                counts = hourly
                logger.info(f"Using hourly baseline ({current_hour}h): {len(counts)} samples")
            elif len(self._window) >= self.min_samples:
                # Fall back to full rolling window
                counts = [c for _, c in self._window]
                logger.info(f"Using rolling window baseline: {len(counts)} samples")
            else:
                # Not enough data yet — keep floor values, don't recalculate
                logger.info("Not enough data for baseline yet — using floor values")
                return

            mean = self._mean(counts)
            stddev = self._stddev(counts, mean)

            # Apply floors — even if real traffic is very low,
            # don't let the baseline drop so low that normal
            # daytime traffic looks like an attack
            self.effective_mean = max(mean, self.floor_mean)
            self.effective_stddev = max(stddev, self.floor_stddev)

            logger.info(
                f"[BASELINE RECALC] mean={self.effective_mean:.2f} "
                f"stddev={self.effective_stddev:.2f} "
                f"samples={len(counts)}"
            )

    def get_stats(self) -> dict:
        """
        Returns current baseline values.
        Called by the dashboard and detector to read the latest numbers.
        """
        with self._lock:
            return {
                "effective_mean": round(self.effective_mean, 3),
                "effective_stddev": round(self.effective_stddev, 3),
                "error_mean": round(self.error_mean, 3),
                "window_size": len(self._window),
                "hourly_slots": list(self._hourly_slots.keys()),
            }

    @staticmethod
    def _mean(values: list) -> float:
        """
        Arithmetic mean — sum of all values divided by count.
        e.g. [2, 4, 6] → (2+4+6)/3 = 4.0
        """
        if not values:
            return 0.0
        return sum(values) / len(values)

    @staticmethod
    def _stddev(values: list, mean: float) -> float:
        """
        Population standard deviation.
        Measures how much values typically vary from the mean.

        Formula: sqrt( sum((x - mean)²) / n )

        Low stddev = traffic is steady and predictable
        High stddev = traffic naturally swings a lot

        The detector uses this as the "unit of normal variation"
        when calculating z-scores.
        """
        if len(values) < 2:
            return 0.0
        # For each value: square the distance from the mean
        # Average those squared distances = variance
        # Square root of variance = standard deviation
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        return math.sqrt(variance)
