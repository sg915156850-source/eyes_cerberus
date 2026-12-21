"""Replay the 3.1 review queue with synthetic events. No root, services or network."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from review import queue
from ssh_activity import findings, summarize


def sample(state):
    login = int(datetime(2026, 12, 21, 14, 8, tzinfo=timezone.utc).timestamp())
    lines = []
    for seconds in (-90, -70, -50, -30, -10, 0):
        action = "Failed" if seconds else "Accepted"
        lines.append(json.dumps({
            "_EXE": "/usr/sbin/sshd", "_UID": "0", "__REALTIME_TIMESTAMP": str((login + seconds) * 1000000),
            "MESSAGE": f"{action} password for demo from 192.0.2.14 port 22111 ssh2",
        }))
    entry, = findings(summarize(lines, login, 5))
    _, category, _, detail = entry.split("|", 3)
    records = [(0, category + "|" + detail),
               (120, "persistence|new in root_authorized_keys: synthetic"),
               (180, "persistence|new in units: worker.service enabled"),
               (240, "persistence|new in units_running: backup.service")]
    now = login + 250
    (state / "heartbeat").write_text(f"{now}\t3.1.0\t30\t0\t0\t1\n")
    (state / "alert_state.tsv").write_text("".join(
        f"{login+t}\t{now}\t{login+t}\t{key}\n" for t, key in records))
    return queue(state, audience="telegram", now=now)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", action="store_true", help="Write an offline interactive page to stdout")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        result = sample(Path(folder))
    if args.html:
        template = Path(__file__).with_name("review.html").read_text(encoding="utf-8")
        payload = json.dumps(result, ensure_ascii=True).replace("<", "\\u003c")
        print(template.replace("/*SAMPLE*/null", payload))
    else:
        print("Eyes Cerberus 3.1 / synthetic observations / UTC")
        for item in result["items"]:
            title = item.get("unit_state") or item.get("surface") or item["category"]
            print(item["first_utc"][11:19], item["id"], item["priority"].ljust(6), title)
        login = result["items"][0]
        print(f"SSH login after {login['failures']} failed attempts.")
        print(f"Root key entry first seen {login['nearby'][0]['seconds_to_key_observation']}s later.")
        print("Verify the session and key separately. Timing alone does not identify who added the key.")
