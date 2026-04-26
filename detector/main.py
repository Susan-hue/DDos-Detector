"""
main.py
-------
The entry point for the Sentinel DDoS detection daemon.
Wires all components together and starts the full detection stack.

Simple analogy: main.py is the shift manager who arrives first,
sets up the operations centre, gives everyone their assignments,
then steps back and lets the team run.

Start order matters:
  1. Config loaded
  2. Logging configured
  3. Components created
  4. Components connected (dependency injection)
  5. Background threads started
  6. Monitor started (blocks forever — this is the main loop)
  7. Graceful shutdown on Ctrl+C or SIGTERM
"""

import os
import sys
import signal
import logging
import threading
import time
import yaml
from datetime import datetime

# --- Import all our modules ---
from monitor   import tail_log
from baseline  import Baseline
from detector  import Detector
from blocker   import Blocker
from unbanner  import Unbanner
from notifier  import Notifier
from dashboard import Dashboard

# Audit log path — same as blocker.py uses
AUDIT_LOG_PATH = "/var/log/ddos-detector/audit.log"


def load_config(path: str = "/app/config.yaml") -> dict:
    """
    Loads config.yaml into a Python dictionary.
    All thresholds, paths, and settings live here — nothing is hardcoded.

    Simple: config.yaml is the instruction manual.
    main.py reads it before doing anything else.
    """
    try:
        with open(path, "r") as f:
            cfg = yaml.safe_load(f)
            if not cfg:
                raise ValueError("config.yaml is empty")
            return cfg
    except FileNotFoundError:
        print(f"[FATAL] config.yaml not found at {path}")
        sys.exit(1)
    except Exception as e:
        print(f"[FATAL] Failed to load config: {e}")
        sys.exit(1)


def setup_logging(config: dict):
    """
    Configures Python's logging system.
    All modules use logger = logging.getLogger(__name__)
    which feeds into this central configuration.

    Simple: sets up the logbook that every component writes to.
    """
    level_str = config.get("logging", {}).get("level", "INFO")
    level = getattr(logging, level_str.upper(), logging.INFO)

    # Create audit log directory if it doesn't exist
    os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        handlers=[
            # Print to stdout so Docker can capture logs with docker logs
            logging.StreamHandler(sys.stdout),
        ]
    )

    logger = logging.getLogger(__name__)
    logger.info("=" * 60)
    logger.info("  SENTINEL — HNG DDoS Detection Engine starting up")
    logger.info("=" * 60)
    return logger


def write_audit(line: str):
    """
    Writes a structured line to the audit log.
    Used by main.py directly for global anomaly events.
    Blocker.py handles ban/unban audit entries.

    Format: [timestamp] ACTION | condition | rate | baseline
    """
    try:
        os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)
        with open(AUDIT_LOG_PATH, "a") as f:
            f.write(line + "\n")
    except Exception as e:
        logging.getLogger(__name__).error(f"Audit log write failed: {e}")


def start_baseline_recalc_loop(baseline: Baseline, stop_event: threading.Event):
    """
    Runs baseline.recalculate() every 60 seconds on a background thread.
    This is what keeps the baseline learning from real traffic over time.

    Simple: like a student who reviews their notes every 60 seconds
    to update their understanding of what "normal" looks like.
    """
    logger = logging.getLogger(__name__)
    interval = baseline.recalc_interval

    def loop():
        while not stop_event.is_set():
            # Wait for the interval, checking stop_event every second
            # so we can shut down cleanly without waiting 60 seconds
            for _ in range(interval):
                if stop_event.is_set():
                    return
                time.sleep(1)

            baseline.recalculate()

            # Write baseline recalculation to audit log
            stats = baseline.get_stats()
            timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            write_audit(
                f"[{timestamp}] BASELINE_RECALC | "
                f"mean={stats['effective_mean']} | "
                f"stddev={stats['effective_stddev']} | "
                f"samples={stats['window_size']}"
            )
            logger.info("[MAIN] Baseline recalculation complete")

    t = threading.Thread(target=loop, daemon=True, name="baseline-recalc")
    t.start()
    return t


def main():
    # ----------------------------------------------------------------
    # 1. Load config and set up logging
    # ----------------------------------------------------------------
    config_path = os.environ.get("CONFIG_PATH", "/app/config.yaml")
    config = load_config(config_path)
    logger = setup_logging(config)

    # stop_event is shared across all threads
    # When we set it, every loop that checks it will exit cleanly
    stop_event = threading.Event()

    # ----------------------------------------------------------------
    # 2. Create all components
    #    Order matters — we create leaves before roots
    #    (things with no dependencies first)
    # ----------------------------------------------------------------

    logger.info("[MAIN] Creating components...")

    # Notifier has no dependencies — create first
    notifier = Notifier(config)

    # Baseline has no dependencies
    baseline = Baseline(config)

    # Unbanner needs detector reference — pass None for now, fix below
    # We break the circular dependency by setting references after creation
    unbanner = Unbanner(config, detector=None)

    # Blocker needs notifier and unbanner
    blocker = Blocker(config, notifier=notifier, unbanner=unbanner)

    # ----------------------------------------------------------------
    # 3. Define anomaly callbacks
    #    These are the functions the detector calls when it flags something
    #    We define them here so they can capture logger and config in closure
    # ----------------------------------------------------------------

    def on_ip_anomaly(ip: str, rate: float, zscore: float, reason: str):
        """
        Called by detector when a single IP is anomalous.
        Triggers: iptables block + Slack alert + audit log entry.
        Must complete within 10 seconds — task brief requirement.
        """
        logger.warning(
            f"[MAIN] IP ANOMALY DETECTED — {ip} "
            f"rate={rate:.1f} zscore={zscore:.2f}"
        )
        # blocker.ban() handles iptables + Slack + audit + unban scheduling
        blocker.ban(ip=ip, rate=rate, zscore=zscore, reason=reason)

    def on_global_anomaly(global_rate: int, zscore: float):
        """
        Called by detector when global traffic is anomalous.
        Triggers: Slack alert ONLY (no iptables block — can't block everyone).
        Also writes to audit log directly here, regardless of Slack status.

        Simple: if the whole crowd rushes the stage, we alert the manager
        but we can't throw the whole crowd out.
        """
        logger.warning(
            f"[MAIN] GLOBAL ANOMALY DETECTED — "
            f"rate={global_rate} zscore={zscore:.2f}"
        )

        # Write to audit log immediately — even if Slack fails,
        # there is always a local record of the global anomaly
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        stats = baseline.get_stats()
        write_audit(
            f"[{timestamp}] GLOBAL_ANOMALY | "
            f"rate={global_rate}req/60s | "
            f"zscore={zscore:.2f} | "
            f"baseline_mean={stats['effective_mean']} | "
            f"action=slack_alert_only"
        )

        # Send Slack alert — runs in background thread inside notifier
        notifier.send_global_alert(
            global_rate=global_rate,
            zscore=zscore
        )

    # ----------------------------------------------------------------
    # 4. Create detector — now that callbacks are defined
    # ----------------------------------------------------------------

    detector = Detector(
        config=config,
        baseline=baseline,
        on_ip_anomaly=on_ip_anomaly,
        on_global_anomaly=on_global_anomaly
    )

    # ----------------------------------------------------------------
    # 5. Break circular dependencies
    #    Now that all objects exist, connect the ones that needed
    #    each other but couldn't be connected at creation time
    # ----------------------------------------------------------------

    # unbanner needs blocker to call blocker.unban() on release
    unbanner.set_blocker(blocker)

    # unbanner needs detector to call detector.unban_ip() on release
    unbanner.detector = detector

    logger.info("[MAIN] All components created and wired.")

    # ----------------------------------------------------------------
    # 6. Set up the dashboard
    #    Inject live component references so dashboard can read
    #    their data on every /api/metrics request
    # ----------------------------------------------------------------

    dashboard = Dashboard(config)
    dashboard.set_state("detector",   detector)
    dashboard.set_state("baseline",   baseline)
    dashboard.set_state("unbanner",   unbanner)
    dashboard.set_state("blocker",    blocker)
    dashboard.set_state("server_ip",  config.get("server_ip", ""))
    dashboard.start()

    logger.info(
        f"[MAIN] Dashboard live at "
        f"http://0.0.0.0:{config.get('dashboard', {}).get('port', 8080)}"
    )

    # ----------------------------------------------------------------
    # 7. Start background threads
    # ----------------------------------------------------------------

    # Baseline recalculation every 60 seconds
    start_baseline_recalc_loop(baseline, stop_event)
    logger.info("[MAIN] Baseline recalculation loop started.")

    # Unbanner loop — checks every second for expired bans
    unbanner.start()
    logger.info("[MAIN] Unbanner loop started.")

    # ----------------------------------------------------------------
    # 8. Graceful shutdown handler
    #    Catches Ctrl+C and SIGTERM (Docker stop sends SIGTERM)
    #    Sets stop_event so all loops exit cleanly
    # ----------------------------------------------------------------

    def shutdown(signum, frame):
        logger.info("[MAIN] Shutdown signal received. Stopping...")
        stop_event.set()
        unbanner.stop()
        dashboard.stop()
        logger.info("[MAIN] Sentinel stopped cleanly.")
        sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)   # Ctrl+C
    signal.signal(signal.SIGTERM, shutdown)   # Docker stop

    # ----------------------------------------------------------------
    # 9. Start the monitor — this blocks forever
    #    Every new Nginx log line flows through here into the detector
    #    This is the main loop — everything else runs in background threads
    # ----------------------------------------------------------------

    log_path = config.get("log_path", "/var/log/nginx/hng-access.log")
    logger.info(f"[MAIN] Starting log monitor on {log_path}")
    logger.info("[MAIN] Sentinel is fully operational. Watching for threats.")

    try:
        tail_log(
            filepath=log_path,
            callback=detector.process_entry,
            stop_event=stop_event
        )
    except Exception as e:
        logger.error(f"[MAIN] Monitor crashed: {e}")
        stop_event.set()
        sys.exit(1)


if __name__ == "__main__":
    main()
