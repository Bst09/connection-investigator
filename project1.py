
import subprocess

def get_process_name(pid):
    result = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True
    )
    
    output = result.stdout.strip()
    
    if not output or "No tasks" in output:
        return "Unknown"
    
    # CSV format: "chrome.exe","1234","Console","1","50,000 K"
    parts = output.split(",")
    if parts:
        return parts[0].strip('"')
    
    return "Unknown"

def get_connections():
    result = subprocess.run(
        ["netstat", "-ano"],
        capture_output=True,
        text=True
    )
    
    connections = []
    
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("TCP"):
            continue
        
        parts = line.split()
        if len(parts) < 5:
            continue
        
        proto        = parts[0]
        local        = parts[1]
        foreign      = parts[2]
        state        = parts[3]
        pid          = parts[4]
        
        foreign_ip   = foreign.rsplit(":", 1)[0]
        foreign_port = foreign.rsplit(":", 1)[1]
        
        process = get_process_name(pid)
        
        connections.append({
            "proto":        proto,
            "local":        local,
            "foreign_ip":   foreign_ip,
            "foreign_port": foreign_port,
            "state":        state,
            "pid":          pid,
            "process":      process
        })
    
    return connections

connections = get_connections()

for c in connections:
    print(f"{c['state']:15} {c['foreign_ip']:25} Port: {c['foreign_port']:6} PID: {c['pid']:6} Process: {c['process']}")

SUSPICIOUS_PORTS = ["4444", "1337", "6666", "8888", "9999", "31337"]

TRUSTED_PROCESSES = [
    "chrome.exe", "msedge.exe", "firefox.exe",
    "svchost.exe", "System", "explorer.exe",
    "OneDrive.exe", "Teams.exe", "Slack.exe",
    "Code.exe", "python.exe", "discord.exe"
]

def analyze_connection(conn):
    flags = []

    # Skip localhost to localhost
    if conn["foreign_ip"] in ["127.0.0.1", "0.0.0.0", "::"]:
        return None

    # Suspicious port
    if conn["foreign_port"] in SUSPICIOUS_PORTS:
        flags.append(f"SUSPICIOUS PORT {conn['foreign_port']}")

    # Unknown process
    if conn["process"] == "Unknown":
        flags.append("UNKNOWN PROCESS")

    # Untrusted process making external connection
    if conn["state"] == "ESTABLISHED":
        if conn["process"] not in TRUSTED_PROCESSES:
            flags.append(f"UNTRUSTED PROCESS: {conn['process']}")

    if flags:
        return flags
    return None
import requests

def lookup_ip(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = r.json()
        if data["status"] == "success":
            return f"{data['org']} ({data['country']})"
        return "Unknown"
    except:
        return "Lookup failed"

# Replace your print loop with this:
print("\n" + "="*70)
print("  CONNECTION INVESTIGATOR — LIVE REPORT")
print("="*70)

clean = 0
flagged = 0

for c in connections:
    flags = analyze_connection(c)

    if flags is None:
        continue

owner = lookup_ip(c["foreign_ip"])

if flags:
    flagged += 1
    print(f"\n⚠  {c['state']:13} {c['foreign_ip']:22} :{c['foreign_port']:6} {c['process']}")
    print(f"   └─ Owner: {owner}")
    for f in flags:
        print(f"   └─ {f}")
else:
    clean += 1
    print(f"✓  {c['state']:13} {c['foreign_ip']:22} :{c['foreign_port']:6} {c['process']:20} {owner}")

print("\n" + "="*70)
print(f"  Clean: {clean}   Flagged: {flagged}")
print("="*70 + "\n")