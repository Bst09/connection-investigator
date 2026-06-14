\# Connection Investigator



A Python-based network security tool that monitors all active TCP connections on a Windows machine in real time.



\## What It Does

\- Runs netstat automatically and parses every active connection

\- Resolves process names for every PID using tasklist

\- Geolocates every foreign IP to identify the owner and country

\- Flags suspicious ports (4444, 1337, 6666) and untrusted processes

\- Prints a color-coded terminal report



\## Skills Demonstrated

\- Python scripting and automation

\- Network forensics and connection analysis

\- Process investigation workflow (netstat → PID → process name)

\- IP geolocation and threat flagging

\- SOC analyst triage methodology



\## How to Run

```bash

pip install requests

python project1.py

```



\## Example Output

✓  ESTABLISHED   142.250.67.14    :443   chrome.exe      Google LLC (US)



⚠  ESTABLISHED   185.234.219.33   :4444  unknown.exe     UNKNOWN



└─ SUSPICIOUS PORT 4444



└─ UNKNOWN PROCESS



\## Tech Stack

Python · subprocess · requests · netstat · tasklist



