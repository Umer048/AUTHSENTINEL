# 🛡️ AUTHSENTINEL
### Linux Authentication Log Analyzer & Threat Detection System

<p align="center">
  <strong>A Python-Based Defensive Cybersecurity Tool for SSH Authentication Monitoring</strong>
</p>

<p align="center">
  <img src="assets/authsentinel-banner.jpg" alt="AUTHSENTINEL Cybersecurity Project Banner" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Focus-Defensive%20Security-red" alt="Defensive Security">
  <img src="https://img.shields.io/badge/Tests-7%20Passing-success" alt="Tests">
</p>

---

## 📌 Overview

**AUTHSENTINEL** is a Python-based defensive cybersecurity project designed to analyze Linux SSH authentication logs and identify potentially suspicious login activity.

It monitors authentication events, detects repeated failed login attempts, identifies multiple usernames targeted from a single IP address, and highlights suspicious failure-to-success login sequences.

The tool generates structured security reports to support basic authentication monitoring and incident investigation.

## ✨ Key Features

- 🔍 **SSH Log Analysis** — Parses supported Linux OpenSSH authentication log entries.
- 🚨 **Brute-Force Pattern Detection** — Identifies repeated failed login attempts.
- 👤 **Username Enumeration Detection** — Detects multiple usernames targeted by a single IP address.
- 🔐 **Login Sequence Correlation** — Identifies successful logins following repeated failures.
- ⚠️ **Threat Classification** — Assigns LOW, MEDIUM, and HIGH severity levels.
- 📄 **Security Reporting** — Generates readable authentication security reports.
- 🆔 **Incident Identification** — Creates unique incident IDs and report timestamps.
- 🧪 **Automated Testing** — Includes seven unit tests for detection logic.

## 🏗️ System Architecture

The following diagram illustrates the AUTHSENTINEL processing pipeline, from authentication log input to security report generation.

<p align="center">
  <img src="assets/architecture.jpg" alt="AUTHSENTINEL System Architecture" width="100%">
</p>

## 🚨 Threat Detection Workflow

AUTHSENTINEL analyzes authentication events and applies configurable detection rules to identify suspicious login patterns.

<p align="center">
  <img src="assets/detection-workflow.jpg" alt="AUTHSENTINEL Threat Detection Workflow" width="100%">
</p>

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Core programming language |
| Linux / Kali Linux | Authentication log source and testing |
| Regular Expressions | Log parsing |
| `ipaddress` | IP address validation |
| `datetime` | Timestamp processing and correlation |
| Python `unittest` | Automated testing |
| Git & GitHub | Version control and project hosting |
| Windows PowerShell | Development environment |

## 📂 Project Structure

```text
AUTHSENTINEL/
│
├── assets/
│   ├── authsentinel-banner.jpg
│   ├── architecture.jpg
│   ├── detection-workflow.jpg
│   ├── terminal-report.jpg
│   └── unit-tests.jpg
│
├── data/
│   └── sample_logs/
│       ├── auth.log
│       ├── kali_auth.log
│       └── username_test.log
│
├── docs/
├── reports/
│
├── src/
│   └── authsentinel/
│       └── main.py
│
├── tests/
│   └── test_detection.py
│
├── README.md
└── .gitignore
```

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Umer048/AUTHSENTINEL.git
cd AUTHSENTINEL
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Virtual Environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux / Kali Linux:**

```bash
source .venv/bin/activate
```

### 4. Run AUTHSENTINEL

From the project root directory:

```bash
python src/authsentinel/main.py
```

The generated security report is saved in:

```text
reports/authsentinel_report.txt
```

## 🧪 Automated Testing

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

The project includes seven automated tests covering:

- Single failed login detection
- Repeated failed login detection
- Multiple username detection
- High-severity classification
- Failure-to-success correlation
- Username mismatch handling
- Correlation time-window validation

<p align="center">
  <img src="assets/unit-tests.jpg" alt="AUTHSENTINEL Automated Unit Tests" width="100%">
</p>

## 💻 Sample Execution

The following image illustrates a controlled local authentication-log analysis run.

<p align="center">
  <img src="assets/terminal-report.jpg" alt="AUTHSENTINEL Terminal Security Report" width="100%">
</p>

## 🚨 Detection Logic

AUTHSENTINEL uses configurable thresholds to classify suspicious authentication activity.

| Severity / Detection | Condition |
|---|---|
| 🟢 LOW | Fewer than 3 failed attempts in the detection window |
| 🟡 MEDIUM | At least 3 failed attempts or 3 distinct usernames within 60 seconds |
| 🔴 HIGH | At least 5 failed attempts within 60 seconds |
| ⚠️ Suspicious Sequence | At least 3 failed attempts followed by a successful login for the same username and IP within 10 minutes |

**Note:** These are educational detection thresholds, not universal security standards.

## 📊 Sample Security Report

```text
AUTHSENTINEL SECURITY REPORT

Incident Report ID: <unique-incident-id>
Analyzed Log File: data/sample_logs/kali_auth.log
Detection Window: 60 seconds

[1] FAILED LOGIN ANALYSIS

IP Address: 127.0.0.1
Total Failed Attempts: 1
Attempts in 60 Seconds: 1
Threat Severity: LOW
Detection Reason: Low number of failed login attempts

[2] SUCCESSFUL LOGIN ANALYSIS

No successful logins found.

[3] SUSPICIOUS FAILURE-THEN-SUCCESS SEQUENCES

No matching suspicious sequences found.

[4] LOG PARSING SUMMARY

Authentication Events Parsed: 1
Invalid IP Addresses: 0
Invalid Timestamps: 0
```

## ⚠️ Limitations & Security Notes

- Detection results identify suspicious patterns; they do not confirm an attack or account compromise.
- The current parser supports selected OpenSSH password-authentication log formats.
- The log year is currently configured in the source code.
- The tool currently analyzes log files rather than collecting live events directly from the operating system.
- Detection thresholds are configurable and may require tuning for real environments.
- Only analyze systems and logs you own or have explicit authorization to inspect.

## 🎯 Project Objectives

This project was developed to gain practical experience in:

- Cybersecurity monitoring and threat detection
- Linux SSH authentication
- Log analysis and parsing
- Python programming
- Authentication event correlation
- Security incident reporting
- Automated software testing

## 👨‍💻 Author

**Cybersecurity Learner**

GitHub: [@Umer048](https://github.com/Umer048)

**Repository:** [AUTHSENTINEL](https://github.com/Umer048/AUTHSENTINEL)

---

<p align="center">
  <strong>🛡️ AUTHSENTINEL — Monitor. Detect. Investigate.</strong>
</p>
