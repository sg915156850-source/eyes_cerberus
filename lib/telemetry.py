"""Read-only, bounded host and Cerberus data shared by Telegram and MCP."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from observations import open_rows, advice, alert_summary, event_snapshot, recent_events, sensor_health, ssh_sources, triage

STATE = Path("/var/lib/eyes-cerberus")
GIB = 1024**3


def load_services(conf):
    services = {"cerberus": ("Eyes Cerberus", "eyes-cerberus.service", ("цербер", "церберус"))}
    try:
        with (conf / "services.tsv").open() as stream:
            for line in stream.read(4096).splitlines()[:16]:
                fields = line.split("\t")
                if not 3 <= len(fields) <= 6:
                    continue
                alias, label, unit, *names = fields
                if (re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", alias) and alias not in services
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}", label)
                        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,100}\.service", unit)):
                    services[alias] = (label, unit, tuple(n.casefold() for n in names if n.isalnum()))
    except (OSError, UnicodeError):
        pass
    return services


SERVICES = load_services(Path(os.environ.get("CERBERUS_CONF_DIR", "/etc/eyes-cerberus")))
SERVICE_STATUS = {
    "active": "работает", "inactive": "остановлен", "failed": "завершился с ошибкой",
    "activating": "запускается", "deactivating": "останавливается", "unknown": "статус недоступен",
}


def service_snapshot(service):
    label, unit, _ = SERVICES[service]
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "is-active", unit], capture_output=True, text=True, timeout=3,
        )
        status = result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        status = "unknown"
    if status not in SERVICE_STATUS:
        status = "unknown"
    return {"service": service, "name": label, "status": status, "status_text": SERVICE_STATUS[status]}


def disk_snapshot():
    fs = os.statvfs("/")
    total = fs.f_blocks * fs.f_frsize
    free = fs.f_bavail * fs.f_frsize
    used = total - fs.f_bfree * fs.f_frsize
    return {"mount": "/", "free_bytes": free, "total_bytes": total,
            "used_percent": (100 * used + used + free - 1) // (used + free) if used + free else None}


def host_snapshot():
    memory = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"MemAvailable", "MemTotal"}:
                memory[key] = int(value.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return {"disk": disk_snapshot(), "load_1_5_15": os.getloadavg(), "cpu_count": os.cpu_count(),
            "memory_available_bytes": memory.get("MemAvailable"), "memory_total_bytes": memory.get("MemTotal")}


def pretty_gib(value):
    return f"{value / GIB:.1f}".replace(".", ",") + " ГиБ"


def disk_text(disk):
    return (f"Основной диск: свободно {pretty_gib(disk['free_bytes'])} "
            f"из {pretty_gib(disk['total_bytes'])}, занято {disk['used_percent']}%.")


def status_text(state):
    service, alerts, host = service_snapshot("cerberus"), alert_summary(state), host_snapshot()
    opened, closed, hard = (sum(alerts[kind].values()) for kind in ("opened", "closed", "hard"))
    open_count = alerts["open_findings"]
    lines = [
        f"Eyes Cerberus {service['status_text']}.",
        f"За сутки: критических событий — {hard}; новых наблюдений — {opened}; закрытых — {closed}.",
    ]
    if alerts["history_status"] != "ok":
        lines[1] = "История за сутки неполна или недоступна."
    current = triage(state, 3)
    if current["monitor"]["heartbeat"] != "fresh" or current["state_status"] != "ok":
        lines.append("⚠ Проверьте /doctor. Сведения о наблюдениях могут быть неполными.")
    if open_count is not None:
        lines.append(f"Открытых наблюдений по последней проверке — {open_count}.")
    for title, count in sorted(alerts["opened"].items(), key=lambda item: (-item[1], item[0]))[:4]:
        lines.append(f"• {title}: {count}")
    for item in current["groups"]:
        if item["priority"] != "watch":
            lines.append(f"Проверить · {item.get('surface', item['title'])} × {item['count']}")
    ssh = ssh_sources(state)
    if ssh["status"] == "ok":
        lines.append(f"SSH за 15 минут · отказов {ssh['failed']}, входов {ssh['accepted']}, "
                     f"после серии отказов {ssh['correlated']}.")
    lines.append("Подробнее в /triage и /sources.")
    lines.append(disk_text(host["disk"]))
    lines.append(f"Нагрузка за 1 / 5 / 15 мин: {' / '.join(f'{value:.2f}' for value in host['load_1_5_15'])} "
                 f"({host['cpu_count']} CPU).")
    if host["memory_available_bytes"] is not None and host["memory_total_bytes"] is not None:
        lines.append(f"Доступно памяти: {pretty_gib(host['memory_available_bytes'])} "
                     f"из {pretty_gib(host['memory_total_bytes'])}.")
    return "\n".join(lines)


def event_text(event):
    timestamp = event["timestamp_utc"]
    when = f"{timestamp[:10]} {timestamp[11:16]} UTC · " if timestamp else ""
    severity = "Критическое событие" if event["severity"] == "HARD" else "Наблюдение"
    port = f" ({event['port']}/TCP)" if "port" in event else ""
    return f"{when}{severity} · {event['title']}{port}"


def explain_event(event):
    category = event["category"]
    if category == "new_listener":
        return "Порт появился относительно базового списка. Из этой записи нельзя определить доступность порта извне."
    if category in ("ssh_burst", "ssh_login_after_failures"):
        return advice(event)[1] + " Адрес и время доступны в /sources."
    if "surface" in event:
        return advice(event)[1]
    if category == "persistence":
        return "Cerberus заметил изменение в автозапуске. Обновление или новая служба тоже могут вызвать этот сигнал."
    if category == "daemon_down":
        return "Нужно проверить состояние службы Eyes Cerberus; мониторинг мог остановиться."
    if event["severity"] == "HARD":
        return "Проверь событие. Это уведомление фиксирует обнаружение; итог автоматической реакции в нём не подтверждён."
    return "Это наблюдение для проверки владельцем."


def _starting(state, service):
    # A missing heartbeat alone is not evidence that a service just started.
    if service not in ("active", "activating"):
        return False
    try:
        with (state / "starting").open("rb") as stream:
            pid, started = stream.read(64).split()
        return (pid.isdigit() and 0 <= time.time() - int(started) <= 120
                and Path("/proc", pid.decode("ascii")).is_dir())
    except (ValueError, OSError):
        return False


def wait_for_pass(state, seconds):
    deadline = time.monotonic() + seconds
    while True:
        result = doctor(state)
        remaining = deadline - time.monotonic()
        pending = result["phase"] == "starting" or (
            result.get("service") in ("active", "activating") and result["monitor"]["heartbeat"] == "unavailable")
        if not pending or remaining <= 0:
            return result
        time.sleep(min(1, remaining))


def doctor(state):
    service, sensor = service_snapshot("cerberus"), sensor_health(state)
    ssh = ssh_sources(state)["status"]
    issues = []
    if service["status"] != "active":
        issues.append("service_" + service["status"])
    if sensor["heartbeat"] != "fresh":
        issues.append("heartbeat_" + sensor["heartbeat"])
    if ssh in ("unavailable", "stale"):
        issues.append("ssh_" + ssh)
    if open_rows(state)[1] != "ok":
        issues.append("incomplete_alert_state")
    phase = "degraded" if issues else "ready"
    if _starting(state, service["status"]):
        phase = "starting"
        issues.append("first_pass_pending")
    elif (state / "starting").exists():
        phase = "degraded"
        issues.append("startup_incomplete")
    return dict(service=service["status"], monitor=sensor, ssh=ssh, issues=issues, phase=phase)


def doctor_text(data):
    if data.get("phase") == "starting":
        return ("Cerberus запускается. Ожидается первый завершённый проход после старта.\n"
                "Пока нет подтверждения работы мониторинга. Повторите /doctor или "
                "выполните sudo cerberus doctor --wait 60.")
    monitor = data["monitor"]
    lines = [f"Cerberus {monitor.get('version', '?')} · {data['service']} · {monitor['heartbeat']}",
             f"Последний проход {monitor.get('last_pass_utc', 'неизвестен')}",
             f"Режим {monitor.get('response_mode', '?')} · SSH {data['ssh']}"]
    if data["issues"]:
        lines.append("Проверьте " + ", ".join(data["issues"]))
        if data["service"] != "active":
            lines.append("Проверьте состояние службы · systemctl status eyes-cerberus.service")
        elif monitor["heartbeat"] != "fresh" or "startup_incomplete" in data["issues"]:
            lines.append("Нет подтверждения нового прохода. Проверьте журнал eyes-cerberus.service.")
        if data["ssh"] in ("unavailable", "stale"):
            lines.append("Сведения о входах неполные. Проверьте доступность журнала OpenSSH.")
    elif data.get("phase") == "ready":
        lines.append("Проход завершён. Откройте /open или sudo cerberus open для разбора наблюдений.")
    return "\n".join(lines)


def triage_text(data):
    lines = []
    if data["monitor"]["heartbeat"] != "fresh" or data["state_status"] != "ok":
        lines.append("⚠ Данные могут быть неполными или устаревшими. Проверьте doctor.")
    for event in data["recent_hard"]:
        lines.append(event_text(event) + ". Проверьте итог реакции.")
    count = data["open_findings"]
    lines.append(f"Открытых наблюдений — {count if count is not None else '?'}, групп — {data['group_count']}.")
    for item in data["groups"]:
        marker = {"urgent": "Срочно", "review": "Проверить", "watch": "Наблюдать"}[item["priority"]]
        name = item.get("surface") or item["title"]
        if "port" in item:
            name = f"TCP/{item['port']} · {item['bind_scope']}"
        if "peer_ref" in item:
            name += " #" + item["peer_ref"]
        lines.append(f"{marker} · {name} × {item['count']} · с {item['first_utc'][:16]} UTC\n{item['next_check']}")
    if data["group_count"] > len(data["groups"]):
        lines.append(f"Ещё групп — {data['group_count'] - len(data['groups'])}.")
    return "\n\n".join(lines)


def sources_text(data):
    if data["status"] != "ok":
        return f"Сведения об SSH недоступны или устарели ({data['status']}). Проверьте doctor."
    lines = [f"SSH за 15 минут до {data['checked_utc'][:16]} UTC.",
             f"Адресов — {data['sources']}, отказов — {data['failed']}, успешных входов — {data['accepted']}.",
             f"Входов после серии отказов по той же учётной записи — {data['correlated']}."]
    if data["capped"]:
        lines.append("Достигнут лимит чтения журнала. Данные могут быть неполными.")
    for peer in data["peers"]:
        lines.append(f"{peer['peer']} #{peer['peer_ref']} · отказов {peer['failed']}, входов {peer['accepted']}")
        if peer["correlated"]:
            lines.append(f"Проверить вход {peer['login_utc'][11:19]} UTC ({peer['method']}) "
                         f"после {peer['prior_failures']} отказов.")
    if data["sources"] > len(data["peers"]):
        lines.append(f"Показано адресов — {len(data['peers'])}.")
    if data["recent_signals"]:
        lines.append("Последние сигналы за сутки по доступным журналам")
        for event in data["recent_signals"]:
            lines.append(f"{event['timestamp_utc'][:16]} UTC · {event['title']} · {event['peer']}")
    lines.append("SSH видит адрес соединения. За ним может быть VPN, NAT или посредник.")
    return "\n".join(lines)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] in ("triage", "sources", "doctor"):
        parser = argparse.ArgumentParser()
        parser.add_argument("--json", action="store_true")
        if sys.argv[1] == "doctor":
            parser.add_argument("--wait", type=int, default=0, metavar="SECONDS")
        args = parser.parse_args(sys.argv[3:])
        state = Path(sys.argv[2])
        cmd = sys.argv[1]
        if cmd == "triage":
            data, formatter = triage(state, 20), triage_text
        elif cmd == "sources":
            data, formatter = ssh_sources(state, reveal=True), sources_text
        else:
            if not 0 <= args.wait <= 300:
                parser.error("--wait must be between 0 and 300 seconds")
            data, formatter = wait_for_pass(state, args.wait), doctor_text
        print(json.dumps(data, ensure_ascii=False) if args.json else formatter(data))
        if cmd == "doctor" and data["issues"]:
            raise SystemExit(1)
    elif len(sys.argv) == 3 and sys.argv[1] == "status":
        print(status_text(Path(sys.argv[2])))
    elif len(sys.argv) == 5 and sys.argv[1] == "alert" and sys.argv[2] in ("SOFT", "HARD"):
        detail = sys.stdin.read(8192)
        event = event_snapshot(*sys.argv[2:], detail)
        if event["category"] == "ssh_login_after_failures":
            count = re.search(r" failures=([0-9]{1,5})(?: |$)", detail)
            if count:
                event["title"] += f" · отказов {count[1]}"
        print(f"{event_text(event)}\n{explain_event(event)}\nПодробнее: /alerts")
    else:
        raise SystemExit("usage: telemetry.py status STATE | alert SEVERITY CATEGORY TIMESTAMP")


if __name__ == "__main__":
    main()
