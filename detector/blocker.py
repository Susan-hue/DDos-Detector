import os
import subprocess
import logging
import threading
from datetime import datetime

logger = logging.getLogger(__name__)

# Audit log path — every ban and unban gets written here as a structured entry
# Format: [timestamp] ACTION ip | condition | rate | baseline | duration
AUDIT_LOG_PATH = "/var/log/ddos-detector/audit.log"


class Blocker:
    def __init__(self, config: dict, notifier, unbanner):
        """
        notifier  - notifier.py instance, sends Slack alerts
        unbanner  - unbanner.py instance, schedules automatic unban

        Simple analogy: the blocker is the bouncer at the door.
        The detector taps the bouncer on the shoulder and says
        "that person is trouble." The bouncer adds them to the
        blacklist and radios the manager (Slack).
        """
        cfg = config.get("blocker", {})

        # If dry_run is True, we log what we WOULD do but don't actually
        # run iptables — useful for testing without root permissions
        self.dry_run = cfg.get("dry_run", False)

        self.notifier = notifier
        self.unbanner = unbanner

        # Lock — ban() can be called from multiple threads simultaneously
        # if multiple IPs are flagged at the same time
        self._lock = threading.Lock()

        # Keep track of banned IPs locally so we don't double-ban
        self._banned = set()

        logger.info(f"Blocker initialised. dry_run={self.dry_run}")

    def ban(self, ip: str, rate: float, zscore: float, reason: str):
        """
        Bans an IP by adding an iptables DROP rule.
        Called by detector.py when a per-IP anomaly is detected.

        Must complete within 10 seconds of detection — task brief requirement.

        ip     - the IP address to block e.g. "1.2.3.4"
        rate   - how many requests/60s triggered the ban
        zscore - the z-score that fired
        reason - human readable description of what triggered the ban
        """
        with self._lock:
            if ip in self._banned:
                # Already banned — don't add duplicate iptables rules
                logger.info(f"[BLOCKER] {ip} already banned, skipping")
                return

            self._banned.add(ip)

        # --- Add iptables DROP rule ---
        # iptables -I INPUT 1 = insert at position 1 (top of the chain)
        # This means it's checked FIRST before any ACCEPT rules below it
        # -s = source IP address to match
        # -j DROP = silently discard all packets from this IP
        # We use -I (insert) not -A (append) so the rule fires immediately
        cmd = ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"]

        if self.dry_run:
            logger.info(f"[DRY RUN] Would run: {' '.join(cmd)}")
        else:
            try:
                # check=True raises an exception if iptables returns an error
                # capture_output=True captures stderr so we can log the error
                subprocess.run(cmd, check=True, capture_output=True)
                logger.info(f"[BLOCKER] iptables DROP rule added for {ip}")
            except subprocess.CalledProcessError as e:
                logger.error(
                    f"[BLOCKER] Failed to add iptables rule for {ip}: "
                    f"{e.stderr.decode().strip()}"
                )
                return

        # --- Write to audit log ---
        # Format required by task brief:
        # [timestamp] BAN ip | condition | rate | baseline | duration
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        duration = "10m"   # first ban is always 10 minutes (backoff schedule)
        audit_line = (
            f"[{timestamp}] BAN {ip} | "
            f"condition={reason} | "
            f"rate={rate:.1f}req/60s | "
            f"zscore={zscore:.2f} | "
            f"duration={duration}"
        )
        self._write_audit(audit_line)

        # --- Send Slack alert ---
        # Must arrive within 10 seconds — notifier sends asynchronously
        self.notifier.send_ban_alert(
            ip=ip,
            rate=rate,
            zscore=zscore,
            reason=reason,
            duration=duration,
            timestamp=timestamp
        )

        # --- Schedule automatic unban ---
        # Backoff schedule: 10min → 30min → 2hrs → permanent
        # unbanner.py tracks how many times each IP has been banned
        self.unbanner.schedule_unban(ip, ban_number=1)

        logger.info(
            f"[BLOCKER] Ban complete for {ip} | "
            f"rate={rate:.1f} zscore={zscore:.2f}"
        )

    def unban(self, ip: str, ban_number: int):
        """
        Removes the iptables DROP rule for an IP.
        Called by unbanner.py when the ban duration expires.

        ban_number - which ban this is (1st, 2nd, 3rd...)
                     used to determine next ban duration if they reoffend
        """
        # iptables -D = delete the first matching rule
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]

        if self.dry_run:
            logger.info(f"[DRY RUN] Would run: {' '.join(cmd)}")
        else:
            try:
                subprocess.run(cmd, check=True, capture_output=True)
                logger.info(f"[BLOCKER] iptables rule removed for {ip}")
            except subprocess.CalledProcessError as e:
                logger.error(
                    f"[BLOCKER] Failed to remove iptables rule for {ip}: "
                    f"{e.stderr.decode().strip()}"
                )

        with self._lock:
            self._banned.discard(ip)

        # --- Write to audit log ---
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        audit_line = (
            f"[{timestamp}] UNBAN {ip} | "
            f"ban_number={ban_number} | "
            f"auto_release=true"
        )
        self._write_audit(audit_line)

        # --- Send Slack unban notification ---
        self.notifier.send_unban_alert(
            ip=ip,
            ban_number=ban_number,
            timestamp=timestamp
        )

    def _write_audit(self, line: str):
        """
        Appends a structured line to the audit log file.

        Simple analogy: like a security guard's logbook —
        every action (ban or unban) gets written down with a timestamp.

        We create the directory automatically if it doesn't exist yet.
        This is defensive programming — never assume a directory exists.
        """
        try:
            # exist_ok=True means don't throw an error if the directory
            # already exists — just silently continue
            os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)
            with open(AUDIT_LOG_PATH, "a") as f:
                f.write(line + "\n")
        except Exception as e:
            # Never let an audit log failure crash the blocker
            # Logging the error is the best we can do here
            logger.error(f"[BLOCKER] Failed to write audit log: {e}")

    def get_banned_ips(self) -> set:
        """
        Returns the current set of banned IPs.
        Called by the dashboard to display the banned IPs list.
        """
        with self._lock:
            return set(self._banned)
