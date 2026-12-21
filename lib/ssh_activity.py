"""One passive OpenSSH observation window. Never connects to a peer."""
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

WINDOW = 900
MAX_ROWS = 4096
MAX_PEERS = 20
EXECUTABLES = {
    "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
    "/usr/lib/ssh/sshd-session", "/usr/libexec/sshd-session",
    "/usr/lib/openssh/sshd-auth", "/usr/libexec/openssh/sshd-auth",
}
AUTH = re.compile(
    r"^(Failed|Accepted) (password|publickey|keyboard-interactive(?:/pam)?) for "
    r"(invalid user )?(\S{1,256}) from ([0-9A-Fa-f:.]{2,45}) port ([0-9]{1,5}) ssh2(?:[: ].*)?$"
)


def peer_ip(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", value):
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr)


def parse_record(record, now):
    if not isinstance(record, dict) or record.get("_UID") != "0":
        return None
    exe = record.get("_EXE")
    if not isinstance(exe, str) or exe not in EXECUTABLES:
        return None
    stamp = record.get("__REALTIME_TIMESTAMP")
    message = record.get("MESSAGE")
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,18}", stamp):
        return None
    micros = int(stamp)
    if not now - WINDOW <= micros // 1000000 <= now or not isinstance(message, str):
        return None
    match = AUTH.fullmatch(message)
    if not match:
        return None
    action, method, invalid, account, address, port = match.groups()
    peer = peer_ip(address)
    if not peer or not 1 <= int(port) <= 65535 or (invalid and action == "Accepted"):
        return None
    return micros, action, method, bool(invalid), account, peer


def summarize(lines, now, threshold):
    """Count all failures, but only correlate earlier failures for a valid matching account."""
    records = []
    for line in lines:
        try:
            row = parse_record(json.loads(line), now)
        except (ValueError, RecursionError):
            continue
        if row:
            records.append(row)
    peers = {}
    failures = Counter()
    correlated = 0
    for micros, action, method, invalid, account, peer in sorted(records, key=lambda row: row[0]):
        when = micros // 1000000
        data = peers.setdefault(peer, dict(peer=peer, first=when, failed=0, accepted=0, correlated=0))
        data["last"] = when
        key = peer, account
        if action == "Failed":
            data["failed"] += 1
            if not invalid:
                failures[key] += 1
        else:
            data["accepted"] += 1
            if failures[key] >= threshold:
                data.update(login_at=when, method=method, prior_failures=failures[key])
                data["correlated"] += 1
                correlated += 1
            failures[key] = 0
    ranked = sorted(peers.values(), key=lambda p: (p["correlated"], p["failed"], p["last"]), reverse=True)
    return dict(status="ok", checked_at=now, threshold=threshold, window_seconds=WINDOW,
                capped=len(lines) >= MAX_ROWS, sources=len(peers), correlated=correlated,
                failed=sum(p["failed"] for p in ranked), accepted=sum(p["accepted"] for p in ranked),
                peers=ranked[:MAX_PEERS])


def observe(threshold):
    now = int(time.time())
    # _EXE and _UID are journal metadata. Never trust the syslog tag alone.
    try:
        result = subprocess.run(
            ["journalctl", "--boot", "--quiet", "--no-pager", "-o", "json", "-n", str(MAX_ROWS),
             "--since", f"@{now - WINDOW}", "--until", f"@{now}",
             "--output-fields=MESSAGE,_EXE,_UID", "-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth"],
            capture_output=True, timeout=5, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return dict(status="unavailable", checked_at=now)
    return summarize(result.stdout.splitlines(), now, threshold)


def findings(snapshot):
    for row in snapshot.get("peers", []):
        if row["correlated"]:
            yield ("SOFT|ssh_login_after_failures|-|peer={peer} login={login_at} "
                   "method={method} failures={prior_failures}").format(**row)
        elif row["failed"] >= snapshot["threshold"]:
            yield "SOFT|ssh_burst|-|peer={peer} failures={failed}".format(**row)


def save(state, snapshot):
    with tempfile.NamedTemporaryFile(mode="w", dir=state, delete=False) as stream:
        json.dump(snapshot, stream, separators=(",", ":"))
    os.replace(stream.name, state / "ssh_window.json")


if __name__ == "__main__":
    directory, limit, dry = sys.argv[1:]
    if not limit.isascii() or not limit.isdigit() or not 1 <= int(limit) <= MAX_ROWS:
        raise SystemExit("SSH_FAILURE_THRESHOLD must be between 1 and 4096")
    current = observe(int(limit))
    if dry == "0":
        save(Path(directory), current)
    if current["status"] != "ok":
        print("Cerberus: SSH journal unavailable", file=sys.stderr)
    for finding in findings(current):
        print(finding)
