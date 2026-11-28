# 🛡️ AUTHSENTINEL
### Linux Authentication Log Analyzer & Threat Detection System

<p align="center">
  <img src="./authsentinel-banner.jpg" alt="AUTHSENTINEL Cybersecurity Project Banner" width="100%">
</p>

<p align="center">
  <strong>A Python-Based Defensive Cybersecurity Tool for SSH Authentication Monitoring</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Focus-Defensive%20Security-red" alt="Defensive Security">
  <img src="https://img.shields.io/badge/Tests-7%20Passing-success" alt="Tests">
</p>

---

## 📌 Project Overview

**AUTHSENTINEL** is a Python-based defensive cybersecurity tool designed to analyze Linux SSH authentication logs and identify potentially suspicious login activity.

It monitors authentication events, detects repeated failed login attempts, identifies attempts involving multiple usernames, analyzes successful logins, and highlights suspicious failure-then-success patterns.

The tool generates a structured security report to help administrators investigate unusual authentication activity.

## 🎯 Project Objectives

- Analyze Linux SSH authentication logs.
- Identify repeated failed login attempts.
- Detect multiple usernames targeted from a single IP address.
- Analyze successful SSH authentication events.
- Identify suspicious login sequences.
- Validate IP addresses.
- Classify suspicious activity by severity.
- Generate structured security reports.
- Perform automated unit testing.

## 🏗️ System Architecture

![AUTHSENTINEL System Architecture](./architecture.jpg)

## ⚙️ How It Works

1. **Log Collection:** Reads SSH authentication log files.
2. **Log Parsing:** Extracts timestamps, usernames, IP addresses, and authentication results.
3. **IP Validation:** Validates extracted IP addresses.
4. **Threat Detection:** Analyzes failed login attempts and suspicious patterns.
5. **Severity Classification:** Assigns LOW, MEDIUM, or HIGH severity.
6. **Report Generation:** Creates a structured security report.

## 🚨 Threat Detection Workflow

![AUTHSENTINEL Detection Workflow](./detection-workflow.jpg)

## 🔍 Detection Capabilities

| Detection | Description |
|---|---|
| Failed Login Monitoring | Tracks failed SSH password attempts |
| Repeated Login Attempts | Identifies repeated failures from one IP |
| Username Enumeration Pattern | Detects multiple usernames targeted by one IP |
| Successful Login Analysis | Tracks successful SSH password logins |
| Failure-Then-Success Detection | Identifies successful logins following repeated failures |
| IP Validation | Checks whether extracted IP addresses are valid |
| Severity Classification | Assigns LOW, MEDIUM, or HIGH severity |

## 📊 Detection Rules

The current educational detection thresholds are:

| Condition | Severity |
|---|---|
| 1–2 failed attempts within 60 seconds | LOW |
| 3–4 failed attempts within 60 seconds | MEDIUM |
| 3 or more different usernames within 60 seconds | MEDIUM |
| 5 or more failed attempts within 60 seconds | HIGH |
| 3 or more failures followed by a successful login for the same username and IP within 10 minutes | Suspicious sequence |

These thresholds are configurable examples, not universal security standards.

**Important:** A suspicious pattern is an indication for investigation, not proof of an attack or compromised account.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.13 | Main programming language |
| Regular Expressions | Authentication log parsing |
| `ipaddress` | IP address validation |
| `datetime` | Timestamp processing |
| `collections` | Authentication event grouping |
| `unittest` | Automated testing |
| Git & GitHub | Version control and project hosting |
| Kali Linux | Controlled SSH log testing |

## 📁 Project Structure

```text
AUTHSENTINEL/
│
├── data/
│   └── sample_logs/
│       ├── auth.log
│       ├── kali_auth.log
│       └── username_test.log
│
├── reports/
│
├── src/
│   └── authsentinel/
│       └── main.py
│
├── tests/
│   └── test_detection.py
│
├── docs/
│
├── assets/
│
├── architecture.jpg
├── authsentinel-banner.jpg
├── detection-workflow.jpg
├── terminal-report.jpg
├── unit-tests.jpg
│
├── .gitignore
└── README.md
```

## 🚀 Installation and Usage

### 1. Clone the Repository

```bash
git clone https://github.com/Umer048/AUTHSENTINEL.git
```

### 2. Navigate to the Project

```bash
cd AUTHSENTINEL
```

### 3. Create a Virtual Environment

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Run AUTHSENTINEL

```bash
python src/authsentinel/main.py
```

The tool reads the configured authentication log file and generates a report in:

```text
reports/authsentinel_report.txt
```

### 5. Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

## 🧪 Automated Testing

AUTHSENTINEL includes seven automated unit tests covering its threat detection and correlation logic.

![AUTHSENTINEL Unit Tests](./unit-tests.jpg)

**Test coverage includes:**

- Single failed login classified as LOW.
- Repeated failed logins classified as MEDIUM.
- Five failed logins classified as HIGH.
- Multiple targeted usernames classified as MEDIUM.
- Successful login following repeated failures detected.
- Different usernames not incorrectly correlated.
- Successful login outside the correlation window not detected.

**Test result: 7 tests passing.**

## 💻 Sample Execution

![AUTHSENTINEL Terminal Report](./terminal_report.png)

### Example Report

```text
=============================================================
              AUTHSENTINEL SECURITY REPORT
=============================================================

[1] FAILED LOGIN ANALYSIS

IP Address: 127.0.0.1
Total Failed Attempts: 1
Attempts in 60 Seconds: 1
Unique Usernames Targeted: 1
Usernames: fakeuser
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

=============================================================
End of AUTHSENTINEL Report
=============================================================
```

*This is an example from a controlled local test environment.*

## 🔐 Security and Limitations

- AUTHSENTINEL is intended for defensive security monitoring and educational use.
- The current parser supports selected OpenSSH password-authentication log patterns.
- It analyzes text log files rather than collecting logs directly from the system journal.
- The log parser currently uses a configured year for timestamps.
- Detection thresholds are configurable and may require tuning for real environments.
- Suspicious authentication activity does not necessarily indicate a successful compromise.
- The tool does not block IP addresses or modify authentication settings.

## 🔮 Future Improvements

Potential future enhancements include:

- Direct integration with Linux authentication logs.
- Support for additional SSH authentication formats.
- Configurable detection thresholds.
- JSON and CSV report exports.
- Improved detection of distributed login attempts.
- A graphical security monitoring dashboard.
- Real-time log monitoring and alerting.

## 👨‍💻 Author

**Muqadads Fatima**

Computer Science Student | Aspiring Cybersecurity Professional

GitHub: [Umer048](https://github.com/Umer048)

Project Repository: [AUTHSENTINEL](https://github.com/Umer048/AUTHSENTINEL)

---

<p align="center">
  <strong>Built for Learning, Detection, and Defensive Cybersecurity.</strong>
</p>
