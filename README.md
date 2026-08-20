# Connection Investigator

A Python tool that monitors active TCP connections on a Windows machine in real time and flags suspicious activity.

## What It Does
- Runs `netstat` automatically and parses every active connection
- Finds the process name behind each connection using `tasklist`
- Looks up the location and owner of each foreign IP
- Flags risky ports (4444, 1337, 6666) and unknown processes
- Shows a clear, color-coded report in the terminal

## Skills Demonstrated
- Python scripting and automation
- Network forensics and connection analysis
- Process investigation (netstat → PID → process name)
- IP geolocation and threat detection
- SOC analyst triage approach

## How to Run
```bash
pip install requests
python project1.py
```

## Example Output
✓ ESTABLISHED 142.250.67.14 :443 chrome.exe Google LLC (US)
⚠ ESTABLISHED 185.234.219.33 :4444 unknown.exe UNKNOWN
└─ SUSPICIOUS PORT 4444
└─ UNKNOWN PROCESS
