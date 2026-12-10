import csv
import re
from collections import Counter
from pathlib import Path

LOG_FILE = Path("data/auth.log")
OUTPUT_FILE = Path("results/suspicious_events.csv")

# Matches both "Failed password for user ..." and "Failed password for invalid user ..."
FAILED_SSH_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_failed_logins(log_path: Path) -> list[dict[str, str]]:
    events = []
    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            match = FAILED_SSH_RE.search(line)
            if match:
                events.append({
                    "username": match.group(1),
                    "ip_address": match.group(2),
                    "event": "Failed Login",
                })
    return events


def write_csv(output_path: Path, events: list[dict[str, str]]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["username", "ip_address", "event"])
        writer.writeheader()
        writer.writerows(events)


def main() -> None:
    if not LOG_FILE.exists():
        raise FileNotFoundError(
            f"Log file not found at {LOG_FILE}. Place your auth.log in data/ first."
        )

    events = parse_failed_logins(LOG_FILE)
    write_csv(OUTPUT_FILE, events)

    ip_counts = Counter(row["ip_address"] for row in events)
    print(f"Total failed logins: {len(events)}")
    print("\nFailed attempts by IP:")
    for ip, count in ip_counts.most_common():
        print(f"  {ip}: {count}")
    print(f"\nSaved report to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()