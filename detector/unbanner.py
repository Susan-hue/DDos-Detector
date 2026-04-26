import time
import logging
import threading
from datetime import datetime

logger = logging.getLogger(__name__)

# Backoff schedule in seconds — indexed by ban number
# ban_number 1 → 600s (10 min)
# ban_number 2 → 1800s (30 min)
# ban_number 3 → 7200s (2 hours)
# ban_number 4+ → None means permanent, never unban
BAN_DURATIONS = {
    1: 600,    # 10 minutes
    2: 1800,   # 30 minutes
    3: 7200,   # 2 hours
    4: None,   # permanent — no release
}

# Human readable versions for Slack alerts and audit log
BAN_DURATION_LABELS = {
    1: "10 minutes",
    2: "30 minutes",
    3: "2 hours",
    4: "permanent",
}


class Unbanner:
    def __init__(self, config: dict, detector):
        """
        detector - the Detector instance from detector.py
                   we need it to call detector.unban_ip() when releasing a ban
                   so the detector stops skipping that IP's requests

        Simple analogy: unbanner is the prison warden with a calendar.
        Every new ban gets an entry on the calendar. The warden checks
        every few seconds — "is anyone due for release?" If yes, release
        them and update the records.
        """
        # How many times each IP has been banned — tracks reoffending
        # Structure: {"1.2.3.4": 2} means this IP has been banned twice
        self._ban_counts = {}

        # Active bans waiting for release
        # Structure: {"1.2.3.4": release_timestamp_float}
        # e.g. {"1.2.3.4": 1714001234.0}
        self._pending_unbans = {}

        # Reference to detector so we can clear the ban there too
        self.detector = detector

        # Reference to blocker — set later via set_blocker()
        # We can't pass it in __init__ because blocker needs unbanner
        # and unbanner needs blocker — circular dependency
        # We break the circle by setting one after both are created
        self.blocker = None

        # Lock — schedule_unban and _run_loop run on different threads
        self._lock = threading.Lock()

        # Background thread that checks for expired bans every second
        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,   # daemon=True means thread dies when main exits
            name="unbanner-loop"
        )

        logger.info("Unbanner initialised.")

    def set_blocker(self, blocker):
        """
        Sets the blocker reference after both objects are created.
        Breaks the circular dependency between blocker and unbanner.
        """
        self.blocker = blocker

    def start(self):
        """Starts the background unban loop thread."""
        self._thread.start()
        logger.info("Unbanner loop started.")

    def stop(self):
        """Signals the background thread to stop cleanly."""
        self._stop_event.set()

    def schedule_unban(self, ip: str, ban_number: int):
        """
        Schedules an automatic unban for an IP after the appropriate duration.
        Called by blocker.py immediately after a ban is applied.

        ip         - the banned IP address
        ban_number - which ban this is (1st, 2nd, 3rd, 4th+)
        """
        with self._lock:
            # Track total ban count for this IP
            current_count = self._ban_counts.get(ip, 0) + 1
            self._ban_counts[ip] = current_count

            # Use the actual ban count to determine duration
            # (not the ban_number passed in, which might be stale)
            effective_ban_number = min(current_count, 4)
            duration = BAN_DURATIONS.get(effective_ban_number)

            if duration is None:
                # Permanent ban — never schedule an unban
                logger.warning(
                    f"[UNBANNER] {ip} has been banned {current_count} times — "
                    f"permanent ban applied, will not be released"
                )
                return

            # Calculate the exact timestamp when this ban should expire
            release_at = time.time() + duration
            self._pending_unbans[ip] = {
                "release_at": release_at,
                "ban_number": effective_ban_number,
                "duration_label": BAN_DURATION_LABELS[effective_ban_number],
            }

            logger.info(
                f"[UNBANNER] {ip} scheduled for release in "
                f"{BAN_DURATION_LABELS[effective_ban_number]} "
                f"(ban #{effective_ban_number})"
            )

    def _run_loop(self):
        """
        Background loop that checks every second for expired bans.

        Simple analogy: like an alarm clock that checks every second —
        "has anyone's release time arrived?" If yes, release them.

        Runs on its own thread so it never blocks the main detector loop.
        """
        logger.info("[UNBANNER] Background loop running.")

        while not self._stop_event.is_set():
            now = time.time()
            to_release = []

            with self._lock:
                for ip, info in list(self._pending_unbans.items()):
                    if now >= info["release_at"]:
                        # This ban has expired — queue it for release
                        to_release.append((ip, info))

                # Remove released IPs from pending dict
                for ip, _ in to_release:
                    del self._pending_unbans[ip]

            # Release bans outside the lock to avoid holding it too long
            for ip, info in to_release:
                self._release(ip, info["ban_number"], info["duration_label"])

            # Check every second — fine-grained enough for 10-minute bans
            time.sleep(1)

    def _release(self, ip: str, ban_number: int, duration_label: str):
        """
        Actually performs the unban — removes iptables rule,
        clears the detector's banned set, writes audit log, sends Slack alert.
        """
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

        logger.info(
            f"[UNBANNER] Releasing {ip} after {duration_label} "
            f"(ban #{ban_number})"
        )

        # Remove iptables rule and send Slack notification
        # blocker.unban() handles both of those
        if self.blocker:
            self.blocker.unban(ip, ban_number)

        # Tell the detector this IP is no longer banned
        # so it can be flagged again if it reoffends
        if self.detector:
            self.detector.unban_ip(ip)

    def get_pending_unbans(self) -> dict:
        """
        Returns info about all currently banned IPs and when they'll be released.
        Used by the dashboard to show the banned IPs list with release times.
        """
        with self._lock:
            now = time.time()
            result = {}
            for ip, info in self._pending_unbans.items():
                seconds_remaining = max(0, info["release_at"] - now)
                result[ip] = {
                    "seconds_remaining": int(seconds_remaining),
                    "ban_number": info["ban_number"],
                    "duration_label": info["duration_label"],
                }
            return result

    def get_ban_counts(self) -> dict:
        """Returns how many times each IP has been banned. For the dashboard."""
        with self._lock:
            return dict(self._ban_counts)
