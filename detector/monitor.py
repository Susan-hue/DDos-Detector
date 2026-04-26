import json
import time
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def tail_log(filepath: str, callback, stop_event):
    """
    Continuously reads new lines from the Nginx access log as they appear.
    Parses each line from JSON text into a Python dictionary.
    Hands each parsed entry to the callback function (the detector).

    Simple analogy: like a post room worker sitting at a conveyor belt —
    picks up each new package (log line), reads the label (parses JSON),
    and hands it to the next person in the chain (detector).

    filepath   - path to the log file e.g. /var/log/nginx/hng-access.log
    callback   - function to call with each parsed log entry (a dict)
    stop_event - a threading.Event; when set, this loop exits cleanly
    """

    path = Path(filepath)

    # Wait until the log file actually exists before we start reading
    # Nginx might not have created it yet if it just started up
    while not path.exists():
        logger.info(f"Waiting for log file to appear: {filepath}")
        time.sleep(2)

    logger.info(f"Log file found. Starting to tail: {filepath}")

    with open(filepath, "r") as f:

        # Jump to the END of the file so we only read NEW lines
        # We don't want to replay old log entries on startup —
        # that would flood the detector with stale data and trigger false blocks
        # seek(0, 2) means: move 0 bytes from the end of the file
        f.seek(0, 2)

        while not stop_event.is_set():
            line = f.readline()

            if not line:
                # No new line has appeared yet
                # Sleep briefly to avoid burning 100% CPU in an empty loop
                # 0.1 seconds = 10 checks per second — fast enough for real time
                time.sleep(0.1)
                continue

            line = line.strip()

            if not line:
                # Line was just whitespace — skip it
                continue

            try:
                # Convert raw JSON text into a Python dictionary
                # '{"source_ip":"1.2.3.4","status":200,...}'
                # becomes {"source_ip": "1.2.3.4", "status": 200, ...}
                # so the detector can do entry["status"], entry["source_ip"] etc.
                entry = json.loads(line)
                callback(entry)

            except json.JSONDecodeError:
                # Malformed line — nginx may have been mid-write when we read
                # Log a warning but keep going — never crash on a bad line
                logger.warning(f"Could not parse log line: {line[:80]}")
                continue
