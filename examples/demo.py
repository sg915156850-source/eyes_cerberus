"""Try v3 using synthetic SSH and baseline events. No root, service or network."""
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from observations import ssh_sources, triage
from ssh_activity import findings, save, summarize

now = 1800000000
lines = []
for i in range(6):
    action = "Accepted" if i == 5 else "Failed"
    lines.append(json.dumps({
        "_EXE": "/usr/sbin/sshd", "_UID": "0", "__REALTIME_TIMESTAMP": str((now - 5 + i) * 1000000),
        "MESSAGE": f"{action} password for demo from 192.0.2.14 port 22111 ssh2",
    }))

with tempfile.TemporaryDirectory() as folder:
    state = Path(folder)
    snapshot = summarize(lines, now, 5)
    save(state, snapshot)
    keys = ["persistence|new in root_authorized_keys: synthetic",
            "persistence|new in units: app.service", "persistence|new in units: queue.service"]
    for signal in findings(snapshot):
        _, category, _, detail = signal.split("|", 3)
        keys.append(f"{category}|{detail}")
    (state / "alert_state.tsv").write_text("".join(f"{now}\t{now}\t{now}\t{k}\n" for k in keys))
    (state / "heartbeat").write_text(f"{now}\t3.0.0\t30\t0\t0\t1\n")
    data = triage(state, now=now)
    source = ssh_sources(state, reveal=True, now=now)["peers"][0]
    print(f"Synthetic data | {data['open_findings']} observations in {data['group_count']} groups")
    for item in data["groups"]:
        print(f"{item['priority']:7}  {item.get('surface', item['category']):26}  x{item['count']}")
    print(f"SSH peer {source['peer']} | {source['prior_failures']} failures before an accepted login")
    print("Verify the session with the account owner. The peer may be a relay.")
