
import re
import csv
from collections import Counter

LOG_FILE = "data/auth.log"
OUTPUT_FILE = "results/suspicious_events.csv"

failed_events = []

pattern = re.compile(
    r"Failed password for (?:invalid user )?(\S+) "
    r"from (\d{1,3}(?:\.\d{1,3}){3})"
)

with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line in file:
        match = pattern.search(line)

        if match:
            username = match.group(1)
            ip_address = match.group(2)

            failed_events.append({
                "username": username,
                "ip_address": ip_address,
                "event": "Failed Login"
            })

ip_counts = Counter(
    event["ip_address"] for event in failed_events
)

with open(OUTPUT_FILE, "w", newline="") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=["username", "ip_address", "event"]
    )
    writer.writeheader()
    writer.writerows(failed_events)

print("Total failed logins:", len(failed_events))
print("\nSuspicious IP addresses:")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} failed attempts")

print("\nReport saved:", OUTPUT_FILE)
