
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict
import ipaddress
import re
import uuid

# ==========================================
# CONFIGURATION
# ==========================================

LOG_FILE = Path("data/sample_logs/kali_auth.log")
REPORT_DIR = Path("reports")
REPORT_FILE = REPORT_DIR / "authsentinel_report.txt"

YEAR = 2026
WINDOW_SECONDS = 60
CORRELATION_WINDOW_MINUTES = 10

HIGH_THRESHOLD = 5
MEDIUM_THRESHOLD = 3
USERNAME_VARIETY_THRESHOLD = 3


# ==========================================
# LOG PARSER
# ==========================================

def parse_log_file():

    failed_attempts = defaultdict(list)
    successful_logins = defaultdict(list)

    stats = {
        "total_lines": 0,
        "sshd_lines": 0,
        "parsed_auth_events": 0,
        "ignored_sshd_lines": 0,
        "invalid_ip_lines": 0,
        "invalid_timestamp_lines": 0
    }

    if not LOG_FILE.exists():
        print(f"[ERROR] Log file not found: {LOG_FILE}")
        return None, None, None

    with LOG_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            stats["total_lines"] += 1

            if "sshd" not in line:
                continue

            stats["sshd_lines"] += 1

            timestamp_match = re.match(
                r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
                line
            )

            if not timestamp_match:
                stats["invalid_timestamp_lines"] += 1
                continue

            try:
                timestamp = datetime.strptime(
                    f"{YEAR} {timestamp_match.group(1)}",
                    "%Y %b %d %H:%M:%S"
                )

            except ValueError:
                stats["invalid_timestamp_lines"] += 1
                continue

            failed_match = re.search(
                r"Failed password for "
                r"(?:invalid user )?(\S+) from (\S+)",
                line
            )

            successful_match = re.search(
                r"Accepted password for (\S+) from (\S+)",
                line
            )

            if not failed_match and not successful_match:
                stats["ignored_sshd_lines"] += 1
                continue

            if failed_match:

                username = failed_match.group(1)
                ip_address = failed_match.group(2)
                event_type = "failed"

            else:

                username = successful_match.group(1)
                ip_address = successful_match.group(2)
                event_type = "successful"

            try:
                validated_ip = str(
                    ipaddress.ip_address(ip_address)
                )

            except ValueError:
                stats["invalid_ip_lines"] += 1
                continue

            event = {
                "timestamp": timestamp,
                "username": username
            }

            if event_type == "failed":
                failed_attempts[validated_ip].append(event)

            else:
                successful_logins[validated_ip].append(event)

            stats["parsed_auth_events"] += 1

    return failed_attempts, successful_logins, stats


# ==========================================
# FAILED LOGIN THREAT DETECTION
# ==========================================

def detect_threats(failed_attempts):

    results = {}

    for ip_address, events in failed_attempts.items():

        events.sort(
            key=lambda event: event["timestamp"]
        )

        max_attempts = 0
        max_unique_usernames = 0

        for current_event in events:

            current_time = current_event["timestamp"]

            window_start = current_time - timedelta(
                seconds=WINDOW_SECONDS
            )

            window_events = [
                event for event in events
                if window_start <= event["timestamp"] <= current_time
            ]

            attempt_count = len(window_events)

            unique_usernames = {
                event["username"] for event in window_events
            }

            max_attempts = max(
                max_attempts,
                attempt_count
            )

            max_unique_usernames = max(
                max_unique_usernames,
                len(unique_usernames)
            )

        all_usernames = sorted({
            event["username"] for event in events
        })

        if max_attempts >= HIGH_THRESHOLD:

            severity = "HIGH"
            reason = "High number of failed login attempts"

        elif (
            max_attempts >= MEDIUM_THRESHOLD
            or max_unique_usernames >= USERNAME_VARIETY_THRESHOLD
        ):

            severity = "MEDIUM"

            if max_unique_usernames >= USERNAME_VARIETY_THRESHOLD:
                reason = "Multiple usernames targeted in a short time"

            else:
                reason = "Repeated failed login attempts"

        else:

            severity = "LOW"
            reason = "Low number of failed login attempts"

        results[ip_address] = {
            "total_attempts": len(events),
            "window_attempts": max_attempts,
            "unique_usernames": all_usernames,
            "window_unique_usernames": max_unique_usernames,
            "severity": severity,
            "reason": reason
        }

    return results


# ==========================================
# FAILED-THEN-SUCCESS CORRELATION
# ==========================================

def detect_failure_then_success(
    failed_attempts,
    successful_logins
):

    suspicious_sequences = []

    correlation_window = timedelta(
        minutes=CORRELATION_WINDOW_MINUTES
    )

    for ip_address, successful_events in successful_logins.items():

        failed_events = failed_attempts.get(
            ip_address,
            []
        )

        for success in successful_events:

            success_time = success["timestamp"]
            username = success["username"]

            matching_failures = [
                event for event in failed_events
                if event["username"] == username
                and success_time - correlation_window
                <= event["timestamp"] < success_time
            ]

            if len(matching_failures) >= MEDIUM_THRESHOLD:

                suspicious_sequences.append({
                    "ip_address": ip_address,
                    "username": username,
                    "failed_attempts": len(matching_failures),
                    "successful_login_time": success_time,
                    "reason": (
                        "Successful login followed at least 3 failed "
                        "attempts for the same username within 10 minutes"
                    )
                })

    return suspicious_sequences


# ==========================================
# REPORT GENERATOR
# ==========================================

def generate_report(
    failed_attempts,
    successful_logins,
    threats,
    stats,
    suspicious_sequences
):

    incident_id = str(uuid.uuid4())
    report_timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    report = []

    report.append("=" * 65)
    report.append("              AUTHSENTINEL SECURITY REPORT")
    report.append("=" * 65)

    report.append(f"\nIncident Report ID: {incident_id}")
    report.append(f"Report Generated: {report_timestamp}")
    report.append(f"Analyzed Log File: {LOG_FILE}")
    report.append(f"Detection Window: {WINDOW_SECONDS} seconds")

    # FAILED LOGIN ANALYSIS

    report.append("\n[1] FAILED LOGIN ANALYSIS")

    if not failed_attempts:
        report.append("No failed login attempts found.")

    for ip_address, result in threats.items():

        report.append(f"\nIP Address: {ip_address}")

        report.append(
            f"Total Failed Attempts: {result['total_attempts']}"
        )

        report.append(
            f"Attempts in 60 Seconds: {result['window_attempts']}"
        )

        report.append(
            f"Unique Usernames Targeted: "
            f"{len(result['unique_usernames'])}"
        )

        report.append(
            f"Usernames: {', '.join(result['unique_usernames'])}"
        )

        report.append(
            f"Different Usernames in 60 Seconds: "
            f"{result['window_unique_usernames']}"
        )

        report.append(
            f"Threat Severity: {result['severity']}"
        )

        report.append(
            f"Detection Reason: {result['reason']}"
        )

    # SUCCESSFUL LOGIN ANALYSIS

    report.append("\n[2] SUCCESSFUL LOGIN ANALYSIS")

    if not successful_logins:
        report.append("No successful logins found.")

    for ip_address, events in successful_logins.items():

        usernames = sorted({
            event["username"] for event in events
        })

        report.append(f"\nIP Address: {ip_address}")

        report.append(
            f"Successful Logins: {len(events)}"
        )

        report.append(
            f"Usernames: {', '.join(usernames)}"
        )

    # CORRELATION ANALYSIS

    report.append(
        "\n[3] SUSPICIOUS FAILURE-THEN-SUCCESS SEQUENCES"
    )

    if not suspicious_sequences:

        report.append(
            "No matching suspicious sequences found."
        )

    for incident in suspicious_sequences:

        report.append(
            f"\nIP Address: {incident['ip_address']}"
        )

        report.append(
            f"Username: {incident['username']}"
        )

        report.append(
            f"Failed Attempts Before Success: "
            f"{incident['failed_attempts']}"
        )

        report.append(
            f"Successful Login Time: "
            f"{incident['successful_login_time']}"
        )

        report.append(
            f"Reason: {incident['reason']}"
        )

        report.append(
            "Investigation recommended; this pattern does not prove compromise."
        )

    # LOG PARSING SUMMARY

    report.append("\n[4] LOG PARSING SUMMARY")

    report.append(
        f"Total Lines Read: {stats['total_lines']}"
    )

    report.append(
        f"SSH Lines Found: {stats['sshd_lines']}"
    )

    report.append(
        f"Authentication Events Parsed: "
        f"{stats['parsed_auth_events']}"
    )

    report.append(
        f"SSH Lines Without Supported Auth Events: "
        f"{stats['ignored_sshd_lines']}"
    )

    report.append(
        f"Invalid IP Addresses: {stats['invalid_ip_lines']}"
    )

    report.append(
        f"Invalid Timestamps: {stats['invalid_timestamp_lines']}"
    )

    report.append(
        f"Non-SSH Lines Ignored: "
        f"{stats['total_lines'] - stats['sshd_lines']}"
    )

    report.append("\n" + "=" * 65)
    report.append("End of AUTHSENTINEL Report")
    report.append("=" * 65)

    return "\n".join(report)


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    print("\nStarting AUTHSENTINEL...")

    failed_attempts, successful_logins, stats = parse_log_file()

    if failed_attempts is None:
        return

    threats = detect_threats(failed_attempts)

    suspicious_sequences = detect_failure_then_success(
        failed_attempts,
        successful_logins
    )

    report = generate_report(
        failed_attempts,
        successful_logins,
        threats,
        stats,
        suspicious_sequences
    )

    print(report)

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_FILE.write_text(
        report,
        encoding="utf-8"
    )

    print(
        f"\n[SUCCESS] Report saved to: {REPORT_FILE}"
    )


if __name__ == "__main__":
    main()
