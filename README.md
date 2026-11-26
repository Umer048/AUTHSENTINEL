\# AUTHSENTINEL

\### Linux Authentication Log Analyzer \& Threat Detection System



AUTHSENTINEL is a Python-based defensive cybersecurity project that analyzes Linux SSH authentication logs and identifies suspicious login activity.



\## Features



\- Parses Linux SSH authentication logs.

\- Detects repeated failed login attempts.

\- Identifies multiple usernames targeted by one IP address.

\- Detects successful logins following repeated failures.

\- Assigns LOW, MEDIUM, and HIGH severity levels.

\- Generates security incident reports.

\- Creates unique incident IDs and report timestamps.

\- Includes automated unit tests.



\## Technologies



\- Python 3

\- Linux / Kali Linux

\- Windows PowerShell

\- Git and GitHub

\- Python unittest



\## Project Structure



```text

AUTHSENTINEL/

├── data/

│   └── sample\_logs/

├── docs/

├── reports/

├── src/

│   └── authsentinel/

│       └── main.py

├── tests/

│   └── test\_detection.py

├── README.md

└── .gitignore

```



\## Installation



Clone the repository:



```bash

git clone YOUR\_GITHUB\_REPOSITORY\_URL

cd AUTHSENTINEL

```



Create a virtual environment:



```bash

python -m venv .venv

```



Activate on Windows PowerShell:



```powershell

.\\.venv\\Scripts\\Activate.ps1

```



\## Run the Project



```bash

python src/authsentinel/main.py

```



\## Run Tests



```bash

python -m unittest discover -s tests -v

```



\## Detection Logic



| Detection | Condition |

|---|---|

| LOW | Fewer than 3 failures in the detection window |

| MEDIUM | At least 3 failures or 3 distinct usernames in 60 seconds |

| HIGH | At least 5 failures in 60 seconds |

| Suspicious sequence | At least 3 failures followed by a successful login for the same username and IP within 10 minutes |



These are configurable educational thresholds, not universal security standards.



\## Important Notes



\- Detection results indicate suspicious patterns, not confirmed attacks or account compromise.

\- The current parser supports selected OpenSSH password authentication log formats.

\- The log year is currently configured in the source code.

\- Only analyze systems and logs you own or are authorized to inspect.

\- Sample log files should be clearly identified as synthetic or test data.



\## Author



Cybersecurity Learner



\## Project Purpose



Built as a hands-on cybersecurity learning project to practice Python programming, Linux authentication monitoring, log analysis, threat detection, and security reporting.

