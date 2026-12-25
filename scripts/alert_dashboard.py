
import argparse
import json
import sys

from collections import Counter
from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt


def read_alerts(file_paths):
    """Read multiple Suricata EVE JSON Lines files."""

    alerts = []
    invalid_lines = 0

    for file_path in file_paths:

        if not file_path.is_file():
            print(f"File not found: {file_path}")
            sys.exit(1)

        with file_path.open("r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, 1):

                if not line.strip():
                    continue

                try:
                    event = json.loads(line)

                except json.JSONDecodeError:
                    invalid_lines += 1
                    print(
                        f"Invalid JSON: {file_path}, "
                        f"line {line_number}"
                    )
                    continue

                if event.get("event_type") != "alert":
                    continue

                alert_data = event.get("alert") or {}

                timestamp = event.get("timestamp")
                parsed_time = None

                if timestamp:
                    try:
                        parsed_time = datetime.fromisoformat(
                            timestamp.replace("Z", "+00:00")
                        )
                    except ValueError:
                        pass

                alerts.append({
                    "signature": alert_data.get(
                        "signature", "Unknown"
                    ),
                    "timestamp": parsed_time,
                    "src_ip": event.get("src_ip", "Unknown"),
                    "dest_ip": event.get("dest_ip", "Unknown"),
                })

    return alerts, invalid_lines


def create_dashboard(alerts, output_path):

    if not alerts:
        print("No alert events found.")
        sys.exit(1)

    # Count alerts by signature.
    signature_counts = Counter(
        alert["signature"] for alert in alerts
    )

    # Group alerts by minute.
    time_counts = Counter()

    for alert in alerts:

        timestamp = alert["timestamp"]

        if timestamp:
            minute = timestamp.replace(
                second=0,
                microsecond=0
            )

            time_counts[minute] += 1

    # Print statistics.
    print("\n========== SURICATA IDS REPORT ==========")

    print(f"Total alerts analyzed: {len(alerts)}")

    print("\nAlerts by signature:")

    for signature, count in signature_counts.most_common():

        print(f"{signature}: {count}")

    print("\n=========================================")

    # Prepare data for signature chart.
    signatures = list(signature_counts.keys())
    counts = list(signature_counts.values())

    # Prepare time-series data.
    sorted_times = sorted(time_counts.keys())

    time_labels = [
        timestamp.strftime("%H:%M")
        for timestamp in sorted_times
    ]

    time_values = [
        time_counts[timestamp]
        for timestamp in sorted_times
    ]

    # Create dashboard.
    fig, axes = plt.subplots(
        2,
        1,
        figsize=(13, 9)
    )

    # Chart 1: Alert distribution.
    axes[0].barh(signatures, counts)

    axes[0].set_title("Suricata Alerts by Signature")
    axes[0].set_xlabel("Number of Alerts")
    axes[0].set_ylabel("Alert Signature")

    axes[0].invert_yaxis()

    # Chart 2: Alert frequency over time.
    if sorted_times:

        axes[1].plot(
            time_labels,
            time_values,
            marker="o"
        )

        axes[1].set_title("Alert Frequency Over Time")
        axes[1].set_xlabel("Time")
        axes[1].set_ylabel("Number of Alerts")

        axes[1].tick_params(
            axis="x",
            rotation=45
        )

        axes[1].grid(True)

    else:

        axes[1].text(
            0.5,
            0.5,
            "No valid timestamps available",
            ha="center",
            va="center"
        )

    fig.suptitle(
        f"Network Intrusion Detection System "
        f"| Total Alerts: {len(alerts)}"
    )

    plt.tight_layout()

    # Save dashboard.
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    plt.savefig(
        output_path,
        dpi=160,
        bbox_inches="tight"
    )

    print(f"\nDashboard saved: {output_path}")

    plt.show()


def main():

    parser = argparse.ArgumentParser(
        description="Suricata IDS Alert Visualization Dashboard"
    )

    parser.add_argument(
        "files",
        nargs="+",
        type=Path,
        help="One or more Suricata EVE JSON Lines files"
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evidence/06-alert-dashboard.png"),
        help="Dashboard output image"
    )

    args = parser.parse_args()

    alerts, invalid = read_alerts(args.files)

    print(f"Invalid JSON lines skipped: {invalid}")

    create_dashboard(
        alerts,
        args.output
    )


if __name__ == "__main__":
    main()
