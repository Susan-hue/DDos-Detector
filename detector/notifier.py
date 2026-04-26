import json
import logging
import threading
from urllib import request, error
from datetime import datetime

logger = logging.getLogger(__name__)


class Notifier:
    def __init__(self, config: dict):
        """
        Reads the Slack webhook URL from config.yaml and sends
        formatted alerts for ban, unban, and global anomaly events.

        Simple analogy: the notifier is the person who picks up
        the phone and calls the manager. It doesn't make decisions —
        it just delivers the message it's given.
        """
        cfg = config.get("slack", {})
        self.webhook_url = cfg.get("webhook_url", "")
        self.enabled = bool(self.webhook_url)

        if not self.enabled:
            logger.warning(
                "[NOTIFIER] No Slack webhook URL found in config. "
                "Alerts will be logged but not sent to Slack."
            )
        else:
            logger.info("[NOTIFIER] Slack notifier initialised.")

    def send_ban_alert(
        self,
        ip: str,
        rate: float,
        zscore: float,
        reason: str,
        duration: str,
        timestamp: str
    ):
        """
        Sends a Slack alert when an IP is banned.
        Required by task brief — must arrive within 10 seconds of detection.

        Runs in a background thread so it never blocks the detector loop.
        Even if Slack is slow, the ban has already been applied.
        """
        message = (
            f":rotating_light: *DDoS Detector — IP BANNED*\n"
            f"*IP:* `{ip}`\n"
            f"*Condition:* {reason}\n"
            f"*Rate:* {rate:.1f} req/60s\n"
            f"*Z-Score:* {zscore:.2f}\n"
            f"*Ban Duration:* {duration}\n"
            f"*Timestamp:* {timestamp}\n"
            f"*Action:* iptables DROP rule added"
        )

        # Send in background thread — don't block the detector
        threading.Thread(
            target=self._send,
            args=(message,),
            daemon=True,
            name="slack-ban-alert"
        ).start()

        logger.info(f"[NOTIFIER] Ban alert queued for {ip}")

    def send_unban_alert(self, ip: str, ban_number: int, timestamp: str):
        """
        Sends a Slack alert when an IP ban is automatically released.
        Task brief requires a Slack notification on every unban.
        """
        message = (
            f":white_check_mark: *DDoS Detector — IP UNBANNED*\n"
            f"*IP:* `{ip}`\n"
            f"*Ban Number:* {ban_number} (lifetime bans for this IP)\n"
            f"*Timestamp:* {timestamp}\n"
            f"*Action:* iptables DROP rule removed\n"
            f"*Note:* IP will be monitored — next ban will be longer"
        )

        threading.Thread(
            target=self._send,
            args=(message,),
            daemon=True,
            name="slack-unban-alert"
        ).start()

        logger.info(f"[NOTIFIER] Unban alert queued for {ip}")

    def send_global_alert(self, global_rate: int, zscore: float):
        """
        Sends a Slack alert when global traffic is anomalous.
        Task brief: global anomaly = Slack alert only, no iptables block.

        Simple: this is the "the whole crowd is acting strange" alarm.
        We can't block everyone so we just alert the human engineer.
        """
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

        message = (
            f":warning: *DDoS Detector — GLOBAL TRAFFIC ANOMALY*\n"
            f"*Global Rate:* {global_rate} req/60s\n"
            f"*Z-Score:* {zscore:.2f}\n"
            f"*Timestamp:* {timestamp}\n"
            f"*Action:* No automatic block — human intervention may be required\n"
            f"*Tip:* Check top IPs on the dashboard for distributed attack patterns"
        )

        threading.Thread(
            target=self._send,
            args=(message,),
            daemon=True,
            name="slack-global-alert"
        ).start()

        logger.info(f"[NOTIFIER] Global alert queued — rate={global_rate}")

    def _send(self, message: str):
        """
        Actually sends the HTTP POST request to the Slack webhook.

        Simple: like dropping a letter in a postbox.
        We package the message as JSON, address it to the webhook URL,
        and send it. Slack handles delivery to the channel.

        This runs on a background thread — if it fails, we log the error
        but never crash the main detector process.
        """
        if not self.enabled:
            # No webhook configured — just log the message locally
            logger.info(f"[NOTIFIER] (Slack disabled) Message: {message}")
            return

        # Package the message as a JSON payload
        # Slack expects: {"text": "your message here"}
        payload = json.dumps({"text": message}).encode("utf-8")

        req = request.Request(
            self.webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        try:
            with request.urlopen(req, timeout=5) as response:
                if response.status == 200:
                    logger.info("[NOTIFIER] Slack message delivered successfully")
                else:
                    logger.warning(
                        f"[NOTIFIER] Slack returned unexpected status: {response.status}"
                    )
        except error.URLError as e:
            # Network error — log it but never crash
            logger.error(f"[NOTIFIER] Failed to send Slack message: {e}")
        except Exception as e:
            # Any other error — same, log and continue
            logger.error(f"[NOTIFIER] Unexpected error sending to Slack: {e}")
