"""
Suricata Response Monitor
CodeAlpha Cybersecurity Internship - Task 4

Watches eve.json in real time and takes action when a high-severity
alert is detected: prints an urgent console message, logs it to a
dedicated critical alerts file, and attempts a desktop notification.
"""

import json
import time
import subprocess
from datetime import datetime

EVE_JSON_PATH = "/var/log/suricata/eve.json"
CRITICAL_LOG_PATH = "critical_alerts.log"
HIGH_SEVERITY = 1  # Suricata: 1 = high, 2 = medium, 3 = low


def send_desktop_notification(title, message):
    """Try to show a desktop notification. Safe to fail silently if unsupported."""
    try:
        subprocess.run(["notify-send", title, message], check=False, timeout=2)
    except FileNotFoundError:
        pass  # notify-send not installed/available — that's fine, console + log still work


def handle_high_severity_alert(event):
    """The 'response' action: alert the user through multiple channels."""
    signature = event["alert"]["signature"]
    src_ip = event.get("src_ip", "?")
    dest_ip = event.get("dest_ip", "?")
    timestamp = event.get("timestamp", "?")

    message = f"[CRITICAL] {timestamp} | {signature} | {src_ip} -> {dest_ip}"

    # 1. Urgent console output
    print("\n" + "!" * 60)
    print(message)
    print("!" * 60 + "\n")

    # 2. Log to a dedicated critical alerts file
    with open(CRITICAL_LOG_PATH, "a") as f:
        f.write(message + "\n")

    # 3. Desktop notification (best-effort)
    send_desktop_notification("Suricata: High Severity Alert", signature)


def follow_eve_json(path):
    """
    Generator that behaves like 'tail -f' — yields new lines as they're
    written to the file, without re-reading lines we've already seen.
    """
    with open(path, "r") as f:
        f.seek(0, 2)  # jump to the end of the file — only watch NEW lines from now on
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)  # no new line yet, wait briefly before checking again
                continue
            yield line


def main():
    print(f"Watching {EVE_JSON_PATH} for high-severity alerts... (Ctrl+C to stop)")
    for line in follow_eve_json(EVE_JSON_PATH):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if event.get("event_type") == "alert":
            severity = event["alert"].get("severity", 3)
            if severity == HIGH_SEVERITY:
                handle_high_severity_alert(event)
            else:
                # Still show low/medium alerts, just quietly
                print(f"[+] {event['alert']['signature']} (severity {severity})")


if __name__ == "__main__":
    main()
