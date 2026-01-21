import subprocess
from datetime import datetime

# -------- Output File --------
report_file = "output/siem_report.txt"

# -------- Counters --------
failed_auth = 0
sudo_commands = 0

# -------- Recent Events (latest 5) --------
recent_events = []

# -------- Get Live System Logs --------
try:
    logs = subprocess.check_output(
        "journalctl --no-pager",
        shell=True,
        text=True,
        errors="ignore"
    )
except subprocess.CalledProcessError:
    logs = ""

lines = logs.splitlines()

# -------- Analyse Logs --------
for line in lines:

    # ---- Failed authentication detection ----
    if "authentication failure" in line or "Failed password" in line:
        failed_auth += 1
        recent_events.append(line.strip())

    # ---- Successful login (optional but useful) ----
    elif "Accepted password" in line:
        recent_events.append(line.strip())

    # ---- Sudo / privilege escalation detection ----
    if "sudo" in line and "COMMAND=" in line:
        sudo_commands += 1
        recent_events.append(line.strip())

# -------- Keep only last 5 events --------
recent_events = recent_events[-5:]

# -------- Severity Calculation --------
if failed_auth == 0:
    severity = "LOW"
elif failed_auth <= 3:
    severity = "MEDIUM"
else:
    severity = "HIGH"

# -------- Severity Explanation --------
if severity == "LOW":
    explanation = "No suspicious authentication activity detected."
elif severity == "MEDIUM":
    explanation = "Multiple failed authentication attempts detected. Monitoring recommended."
else:
    explanation = "High number of failed authentication attempts detected. Possible brute-force or intrusion attempt."

# -------- Alert Rules --------
alerts = []

if failed_auth >= 3:
    alerts.append("Brute-force login risk detected (multiple failed authentication attempts).")

if sudo_commands >= 50:
    alerts.append("High sudo usage detected (possible privilege abuse).")

if not alerts:
    alerts.append("No critical security alerts detected.")

# -------- Scan Time --------
scan_time = datetime.now().strftime("%d %b %Y, %I:%M %p")

# -------- Write Report --------
with open(report_file, "w") as report:
    report.write("Mini SIEM Security Report\n")
    report.write("-------------------------\n")
    report.write(f"Failed Authentication Attempts: {failed_auth}\n")
    report.write(f"Sudo Commands Executed: {sudo_commands}\n")
    report.write(f"Risk Severity Level: {severity}\n")
    report.write(f"Severity Explanation: {explanation}\n")
    report.write(f"Last Scan Time: {scan_time}\n")

    report.write("Active Alerts:\n")
    for alert in alerts:
        report.write(f"- {alert}\n")

    report.write("Recent Security Events:\n")
    for event in recent_events:
        report.write(f"- {event}\n")

# -------- Console Output --------
print("Mini SIEM Report Generated")
print(f"Failed Authentication Attempts: {failed_auth}")
print(f"Sudo Commands Executed: {sudo_commands}")
print(f"Risk Severity Level: {severity}")
print(f"Severity Explanation: {explanation}")
print(f"Last Scan Time: {scan_time}")
print("Active Alerts:")
for alert in alerts:
    print(f"- {alert}")

print("Recent Security Events:")
for event in recent_events:
    print(f"- {event}")
