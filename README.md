# CodeAlpha Network Intrusion Detection System (NIDS)

A Suricata-based network intrusion detection system built for the CodeAlpha Cybersecurity Internship (Task 4). Detects suspicious network activity using both custom rules and the Emerging Threats Open ruleset, responds to high-severity alerts, and visualizes detected activity on a dashboard.

## Features

- Live network traffic monitoring using Suricata (IDS mode)
- Custom detection rule (ICMP ping detection) written from scratch
- Real-world threat signatures via the Emerging Threats Open ruleset
- Automated response mechanism for high-severity alerts (console alert, dedicated log file, desktop notification)
- Multi-panel visualization dashboard: alert counts by rule, severity breakdown, and alerts over time

## Requirements

- Linux (tested on Kali Linux)
- Suricata 8.x
- Python 3.7+
- `matplotlib` (for visualization)

## Installation

```bash
sudo apt install suricata
sudo suricata-update
pip install matplotlib --break-system-packages
```

## Configuration

- `HOME_NET` set in `/etc/suricata/suricata.yaml` to match the local network range
- Custom rule added in `local.rules`:
  ```
  alert icmp any any -> $HOME_NET any (msg:"ICMP Ping Detected"; sid:1000001; rev:1;)
  ```
- Rule file referenced in `suricata.yaml` under `rule-files`
- Emerging Threats Open ruleset installed via `suricata-update`, providing real-world attack signatures (e.g., scan detection, suspicious hostnames, known attack response patterns)

## Usage

**1. Validate configuration:**
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -i eth0
```

**2. Start live monitoring:**
```bash
sudo suricata -c /etc/suricata/suricata.yaml -i eth0
```

**3. Run the response monitor** (in a separate terminal, watches for high-severity alerts in real time):
```bash
sudo python3 response_monitor.py
```

**4. Generate the visualization dashboard** (after some alerts have been logged):
```bash
sudo python3 visualize_alerts.py
```

## How detection was tested

- **ICMP rule**: triggered by running `ping` against the local gateway, confirmed in `/var/log/suricata/fast.log`
- **Emerging Threats rules**: triggered naturally by normal DHCP activity (hostname disclosure) and by visiting `testmyids.com`, a public test endpoint designed specifically to trigger a known benign test signature (`GPL ATTACK_RESPONSE id check returned root`)
- **Response mechanism**: verified using both a real severity-2 alert (testmyids.com) and a manually injected severity-1 test event, confirming the script correctly distinguishes severity levels and only escalates on genuinely high-severity events

## Output examples

**Alert log** (`/var/log/suricata/fast.log`):
```
07/13/2026-00:14:28  [**] [1:1000001:1] ICMP Ping Detected [**] [Priority: 3] {ICMP} 192.168.64.4 -> 192.168.64.1
```

**Critical alerts log** (`critical_alerts.log`), populated only by high-severity events:
```
[CRITICAL] 2026-07-14T01:00:00 | TEST High Severity Alert | 192.168.64.4 -> 1.2.3.4
```

**Dashboard** (`alert_dashboard.png`): three-panel view showing alert counts by rule signature, severity distribution (pie chart), and a timeline of when alerts occurred, color-coded by severity.

## What I learned

- The difference between signature-based and anomaly-based intrusion detection
- How to write and register a custom Suricata rule from scratch
- The distinction between an IDS (detects and alerts) and an IPS (detects and blocks)
- How real threat intelligence rulesets (Emerging Threats) classify and prioritize different types of suspicious traffic by severity
- How to build a live log-watching mechanism in Python (tailing a growing file) to drive automated responses
- How to parse structured JSON event logs and turn them into meaningful visualizations

## Disclaimer

This project is for educational purposes only, built and tested exclusively on a personal, isolated virtual machine. Only monitor networks you own or have explicit permission to monitor.

## Author

Built as part of the CodeAlpha Cybersecurity Internship.
