import re
import csv
from pathlib import Path
from collections import Counter

LOG_FILE = Path("data/auth.log")
OUTPUT_FILE = Path("results/suspicious_events.csv")

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

failed_events = []

pattern = re.compile(
    r"Failed password for (?:invalid user )?(\S+) "
    r"from (\d{1,3}(?:\.\d{1,3}){3})"
)

if not LOG_FILE.exists():
    raise FileNotFoundError(
        f"Log file not found: {LOG_FILE}. Add your Linux auth.log to the data folder."
    )

with LOG_FILE.open("r", encoding="utf-8", errors="replace") as file:
    for line in file:
        match = pattern.search(line)
        if match:
            failed_events.append({
                "username": match.group(1),
                "ip_address": match.group(2),
                "event": "Failed Login"
            })

with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=["username", "ip_address", "event"]
    )
    writer.writeheader()
    writer.writerows(failed_events)

ip_counts = Counter(event["ip_address"] for event in failed_events)

print("Total failed logins:", len(failed_events))
print("\nFailed attempts by IP:")
for ip, count in ip_counts.most_common():
    print(f"{ip}: {count} failed attempts")

print("\nReport saved:", OUTPUT_FILE)
