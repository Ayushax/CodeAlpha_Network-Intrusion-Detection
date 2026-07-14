"""
Suricata Alert Visualizer (Dashboard Version)
CodeAlpha Cybersecurity Internship - Task 4 (Bonus)

Reads Suricata's eve.json log and builds a 3-panel dashboard:
1. Alert counts by rule signature
2. Severity breakdown
3. Alerts over time
"""

import json
from datetime import datetime
from collections import Counter
import matplotlib.pyplot as plt

EVE_JSON_PATH = "/var/log/suricata/eve.json"

# Colors mapped to Suricata's severity levels (1 = most severe, 3 = least)
SEVERITY_COLORS = {1: "#d62728", 2: "#ff7f0e", 3: "#2ca02c"}
SEVERITY_LABELS = {1: "High (1)", 2: "Medium (2)", 3: "Low (3)"}


def load_alerts(path):
    """Parse eve.json and return a list of alert dicts with the fields we need."""
    alerts = []
    with open(path, "r") as f:
        for line in f:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") == "alert":
                alerts.append({
                    "signature": event["alert"]["signature"],
                    "severity": event["alert"].get("severity", 3),
                    "timestamp": event["timestamp"],
                    "src_ip": event.get("src_ip", "?"),
                    "dest_ip": event.get("dest_ip", "?"),
                })
    return alerts


def build_dashboard(alerts):
    if not alerts:
        print("No alerts found yet. Generate some traffic first.")
        return

    signatures = [a["signature"] for a in alerts]
    severities = [a["severity"] for a in alerts]
    # Parse ISO timestamps into actual datetime objects for plotting
    times = [datetime.fromisoformat(a["timestamp"]) for a in alerts]

    sig_counts = Counter(signatures)
    sev_counts = Counter(severities)

    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    fig.suptitle("Suricata IDS Alert Dashboard", fontsize=16, fontweight="bold")

    # --- Panel 1: Alert counts by signature ---
    ax1 = axes[0]
    labels = list(sig_counts.keys())
    values = list(sig_counts.values())
    bars = ax1.barh(labels, values, color="#1f77b4")
    ax1.set_xlabel("Number of Alerts")
    ax1.set_title("Alerts by Rule Signature")
    # Label each bar with its exact count
    for bar in bars:
        width = bar.get_width()
        ax1.text(width + 0.05, bar.get_y() + bar.get_height() / 2,
                  str(int(width)), va="center")

    # --- Panel 2: Severity breakdown (pie chart) ---
    ax2 = axes[1]
    sev_labels = [SEVERITY_LABELS.get(s, f"Level {s}") for s in sev_counts.keys()]
    sev_values = list(sev_counts.values())
    sev_colors = [SEVERITY_COLORS.get(s, "#888888") for s in sev_counts.keys()]
    ax2.pie(sev_values, labels=sev_labels, colors=sev_colors,
            autopct="%1.0f%%", startangle=90)
    ax2.set_title("Alerts by Severity")

# --- Panel 3: Alerts over time ---
    ax3 = axes[2]
    point_colors = [SEVERITY_COLORS.get(s, "#888888") for s in severities]
    ax3.scatter(times, range(len(times)), c=point_colors, s=60)
    ax3.set_xlabel("Time")
    ax3.set_ylabel("Alert #")
    ax3.set_title("Alerts Over Time")
    fig.autofmt_xdate(rotation=30)

    # Add a manual legend showing what each color means
    legend_handles = [
        plt.Line2D([0], [0], marker='o', color='w', label=SEVERITY_LABELS[s],
                   markerfacecolor=color, markersize=9)
        for s, color in SEVERITY_COLORS.items()
    ]
    ax3.legend(handles=legend_handles, title="Severity", loc="upper left", fontsize=8)
    plt.tight_layout()
    plt.savefig("alert_dashboard.png", dpi=150)
    print("Dashboard saved as alert_dashboard.png")

    print(f"\nTotal alerts: {len(alerts)}")
    print("\nBy signature:")
    for sig, count in sig_counts.most_common():
        print(f"  {sig}: {count}")
    print("\nBy severity:")
    for sev, count in sorted(sev_counts.items()):
        print(f"  {SEVERITY_LABELS.get(sev, sev)}: {count}")


if __name__ == "__main__":
    alerts = load_alerts(EVE_JSON_PATH)
    build_dashboard(alerts)
