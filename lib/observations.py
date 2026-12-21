"""Allowlisted views of local sensor data for human and MCP clients."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time

from ssh_activity import MAX_PEERS, MAX_ROWS, WINDOW, peer_ip

CATEGORIES = {
    "ssh_rollback": "Восстановлены предыдущие параметры SSH",
    "ssh_burst": "Серия отказов SSH",
    "ssh_login_after_failures": "Успешный вход SSH после серии отказов",
    "config_untrusted": "Автоматическая реакция отключена из-за прав на конфигурацию",
    "deleted_exe": "Процесс работает из удалённого файла",
    "baseline_seeded": "Добавлен раздел эталонного снимка",
    "review_requested": "Запрошено подтверждение изменения",
    "accepted": "Изменение принято в эталон",
    "listener_expanded": "Порт перестал быть только локальным",
    "new_listener": "Новый слушающий TCP-порт",
    "persistence": "Изменение механизма автозапуска",
    "high_cpu": "Длительная высокая загрузка процессора",
    "upx_new": "Найден новый упакованный исполняемый файл",
    "exe_in_volatile": "Программа запущена из временного каталога",
    "daemon_down": "Eyes Cerberus остановился с ошибкой",
    "malware_path": "Файл совпал с известным признаком вредоносной программы",
    "malware_hash": "Контрольная сумма файла совпала с сигнатурой",
    "malware_proc": "Процесс совпал с сигнатурой",
    "c2_socket": "Соединение совпало с сетевой сигнатурой",
    "c2_beacon": "Обнаружена активность по сетевой сигнатуре",
    "miner": "Процесс совпал с признаком майнера",
    "revshell": "Процесс совпал с признаком удалённой оболочки",
    "fileless": "Обнаружено исполнение из памяти",
    "loader": "Обнаружен подозрительный загрузчик",
    "quarantine_restore": "Файл восстановлен из карантина",
}


def category_title(category):
    return CATEGORIES.get(category, "Другое наблюдение Cerberus")


MIB = 1024 * 1024
SURFACES = {
    "root_authorized_keys": "Сверьте отпечатки ключей root с владельцами доступов.",
    "accounts": "Сверьте UID и оболочку новых учётных записей с установкой пакетов.",
    "sshd_config": "Проверьте изменения способов входа и правил для root.",
    "sudoers": "Сверьте новые права sudo с согласованными изменениями.",
    "pam": "Проверьте изменения модулей аутентификации и обновления пакетов.",
    "ld_preload": "Установите, кто добавил библиотеку в ld.so.preload.",
    "root_shell_rc": "Сравните файлы запуска оболочки root с доверенной копией.",
    "setuid": "Проверьте владельца и назначение привилегированного файла.",
    "crontab": "Сверьте расписание root с ожидаемыми заданиями.",
    "cron_system": "Проверьте новые системные задания cron.",
    "units": "Сверьте состояние служб с журналом установки и развёртывания.",
    "units_running": "Сверьте запущенные службы с ожидаемыми.",
}
PRIORITY = {"urgent": 0, "review": 1, "watch": 2}


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def read_tail(path, size):
    with path.open("rb") as stream:
        start = max(0, stream.seek(0, os.SEEK_END) - size)
        stream.seek(start)
        data = stream.read(size)
    if start:
        data = data.partition(b"\n")[2]
    return data.decode("utf-8", "replace").split("\n"), bool(start)


def open_rows(state):
    try:
        lines, partial = read_tail(state / "alert_state.tsv", 2 * MIB)
    except OSError:
        return [], "unavailable"
    rows = []
    for line in lines:
        if not line:
            continue
        fields = line.split("\t", 3)
        if len(fields) != 4 or not all(re.fullmatch(r"[0-9]{1,10}", x) for x in fields[:3]):
            partial = True
            continue
        _, seen, first, key = fields
        if "|" not in key or not 0 < int(first) <= int(seen):
            partial = True
            continue
        rows.append((int(first), int(seen), *key.split("|", 1)))
    return rows, "partial" if partial else "ok"


def alert_summary(state, now=None):
    now = int(time.time()) if now is None else now
    counts = {"opened": Counter(), "closed": Counter(), "hard": Counter()}
    history_status = "unavailable"
    for suffix in ("", ".1", ".2", ".3", ".4", ".5"):
        try:
            lines, partial = read_tail(state / ("alert_history.tsv" + suffix), 2 * MIB)
        except FileNotFoundError:
            continue
        except OSError:
            history_status = "partial"
            continue
        if history_status == "unavailable":
            history_status = "ok"
        if partial:
            history_status = "partial"
        for line in lines:
            if not line:
                continue
            row = line.split("\t")
            if len(row) != 3 or row[1] not in counts or not re.fullmatch("[0-9]{1,10}", row[0]):
                history_status = "partial"
                continue
            if now - 86400 <= int(row[0]) <= now:
                counts[row[1]][category_title(row[2])] += 1
    rows, status = open_rows(state)
    return {"period_hours": 24, "open_findings": len(rows) if status != "unavailable" else None,
            "state_status": status, "history_status": history_status,
            **{kind: dict(counter) for kind, counter in counts.items()}}


def peer_reference(peer):
    return hashlib.sha256(peer.encode("ascii")).hexdigest()[:12]


def classify(category, detail):
    category = category if isinstance(category, str) and category in CATEGORIES else "other"
    out = {"category": category, "title": category_title(category)}
    if not isinstance(detail, str):
        return out
    if category in ("new_listener", "listener_expanded"):
        port = re.match(r"^new LISTEN port ([0-9]{1,5})(?:\s|$)", detail)
        if port and 1 <= int(port[1]) <= 65535:
            out["port"] = int(port[1])
    elif category == "persistence":
        surface = detail.partition(":")[0].removeprefix("new in ")
        if surface in SURFACES:
            out["surface"] = surface
    elif category in ("ssh_burst", "ssh_login_after_failures"):
        peer = peer_ip(detail.split(" ", 1)[0].removeprefix("peer="))
        if peer:
            out.update(peer_ref=peer_reference(peer), role="ssh_peer")
    elif category == "c2_socket":
        match = re.match(r"established connection to C2 (\S+) :: ", detail)
        peer = peer_ip(match[1]) if match else None
        if peer:
            out.update(peer_ref=peer_reference(peer), role="socket_peer")
    return out


def event_snapshot(severity, category, timestamp, detail=""):
    try:
        moment = datetime.fromisoformat(timestamp.replace("Z", "+00:00")) if isinstance(timestamp, str) else None
        timestamp = utc(moment.timestamp()) if moment and moment.tzinfo else None
    except (ValueError, OverflowError, OSError):
        timestamp = None
    return dict(severity=severity, timestamp_utc=timestamp, **classify(category, detail))


def recent_events(state, limit=5, hard_since=None, ssh_since=None):
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("limit must be an integer from 1 to 20")
    events = []
    for name in ("events.jsonl", "events.jsonl.1"):
        try:
            lines, _ = read_tail(state / name, MIB)
        except OSError:
            continue
        for line in reversed(lines):
            if not line:
                continue
            try:
                raw = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(raw, dict) or raw.get("severity") not in ("HARD", "SOFT"):
                continue
            if hard_since is not None and raw["severity"] != "HARD":
                continue
            item = event_snapshot(raw["severity"], raw.get("category"), raw.get("ts"), raw.get("detail"))
            if hard_since is not None and not utc(hard_since) <= (item["timestamp_utc"] or "") <= utc(hard_since + 86400):
                continue
            if ssh_since is not None:
                if item["category"] not in ("ssh_burst", "ssh_login_after_failures"):
                    continue
                if not utc(ssh_since) <= (item["timestamp_utc"] or "") <= utc(ssh_since + 86400):
                    continue
                if not isinstance(raw.get("detail"), str):
                    continue
                address = peer_ip(raw["detail"].partition(" ")[0].removeprefix("peer="))
                if not address:
                    continue
                item["peer"] = address
            events.append(item)
            if len(events) == limit:
                return events
    return events


def sensor_health(state, now=None):
    now = int(time.time()) if now is None else now
    try:
        with (state / "heartbeat").open("rb") as stream:
            fields = stream.read(128).decode("ascii").strip().split("\t")
        stamp, version, interval, auto, dry, ssh = fields
        if not (re.fullmatch(r"[0-9]{1,10}", stamp) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
                and re.fullmatch(r"[1-9][0-9]{0,4}", interval) and {auto, dry, ssh} <= {"0", "1"}):
            raise ValueError
        age = now - int(stamp)
    except (OSError, ValueError):
        return {"heartbeat": "unavailable"}
    return {"version": version, "last_pass_utc": utc(int(stamp)), "age_seconds": age,
            "heartbeat": "fresh" if 0 <= age <= max(180, 3 * int(interval)) else "stale",
            "interval_seconds": int(interval), "ssh_enabled": ssh == "1",
            "response_mode": "dry_run" if dry == "1" else "automatic" if auto == "1" else "observe"}


def ssh_sources(state, reveal=False, now=None):
    now = int(time.time()) if now is None else now
    result = _window(state, reveal, now)
    if reveal:
        result["recent_signals"] = recent_events(state, 5, ssh_since=now - 86400)
    return result


def _window(state, reveal, now):
    monitor = sensor_health(state, now)
    if monitor.get("ssh_enabled") is False:
        return {"status": "disabled"}
    try:
        with (state / "ssh_window.json").open("rb") as stream:
            data = json.loads(stream.read(16384))
        if not isinstance(data, dict) or data.get("status") != "ok":
            raise ValueError

        def number(row, field, maximum=MAX_ROWS):
            n = row[field]
            if type(n) is not int or not 0 <= n <= maximum:
                raise ValueError
            return n

        checked = number(data, "checked_at", 9999999999)
        age = now - checked
        result = {k: number(data, k) for k in ("threshold", "sources", "failed", "accepted", "correlated")}
        if not isinstance(data["peers"], list) or type(data["capped"]) is not bool:
            raise ValueError
        rows = []
        for row in data["peers"][:MAX_PEERS]:
            address = peer_ip(row["peer"])
            if not address:
                raise ValueError
            item = {key: number(row, key) for key in ("failed", "accepted", "correlated")}
            item.update(peer_ref=peer_reference(address), first_utc=utc(number(row, "first", checked)),
                        last_utc=utc(number(row, "last", checked)))
            if reveal:
                item["peer"] = address
            if item["correlated"]:
                method = row["method"]
                if method not in ("password", "publickey", "keyboard-interactive", "keyboard-interactive/pam"):
                    raise ValueError
                item.update(login_utc=utc(number(row, "login_at", checked)), method=method,
                            prior_failures=number(row, "prior_failures"))
            rows.append(item)
        return dict(result, status="ok" if 0 <= age <= max(240, 4 * monitor.get("interval_seconds", 30)) else "stale",
                    checked_utc=utc(checked), window_seconds=WINDOW, capped=data["capped"], peers=rows,
                    attribution="Observed SSH peer only. NAT, VPN or a relay may hide the origin.")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {"status": "unavailable"}


def listener_scopes():
    """Only provide current bind scope for ports already in open findings."""
    try:
        snapshot = subprocess.run(["ss", "-tlnH"], capture_output=True, timeout=3, text=True, check=True)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None
    ports = {}
    for line in snapshot.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address, _, port = fields[3].rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port):
            continue
        try:
            ip = ipaddress.ip_address(address.strip("[]").split("%")[0]) if address != "*" else None
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            scope = "loopback" if ip and ip.is_loopback else "non_loopback"
        except ValueError:
            scope = "unknown"
        if ports.get(int(port)) != "non_loopback":
            ports[int(port)] = scope
    return ports


def advice(item):
    category, surface = item["category"], item.get("surface")
    if surface in SURFACES:
        level = "watch" if surface in ("units", "units_running") else "review"
        return level, SURFACES[surface]
    if category == "ssh_login_after_failures":
        return "urgent", "Сверьте время входа и адрес с владельцем учётной записи. Проверьте сессии, ключи и sudo."
    if category == "ssh_burst":
        return "watch", "Проверьте /sources и сопоставьте отказы с успешными входами."
    if "port" in item:
        if item.get("bind_scope") == "not_listening":
            return "watch", "Сейчас порт не слушается. Проверьте, какой процесс запускался."
        if item.get("bind_scope") == "loopback":
            return "watch", "Сейчас порт слушает только loopback. Сверьте локальную службу."
        return "review", "Уточните владельца порта и правила доступа. Внешняя доступность не проверялась."
    if category in ("fileless", "loader", "revshell", "miner", "c2_beacon"):
        return "urgent", "Проверьте исполняемый файл, родительский процесс и соединения по локальным снимкам."
    return "review", "Сопоставьте время события с изменениями на сервере и локальными журналами."


def triage(state, limit=10, now=None):
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("limit must be an integer from 1 to 20")
    now = int(time.time()) if now is None else now
    rows, status = open_rows(state)
    groups = {}
    scopes = listener_scopes() if any(r[2] in ("new_listener", "listener_expanded") for r in rows) else None
    for first, last, category, detail in rows:
        item = classify(category, detail)
        if "port" in item:
            item["bind_scope"] = scopes.get(item["port"], "not_listening") if scopes is not None else "unknown"
        key = tuple(item.items())
        if key not in groups:
            level, action = advice(item)
            groups[key] = dict(item, count=0, priority=level, next_check=action,
                               first_utc=utc(first), last_utc=utc(last))
        group = groups[key]
        group["count"] += 1
        group["first_utc"] = min(group["first_utc"], utc(first))
        group["last_utc"] = max(group["last_utc"], utc(last))
    items = sorted(groups.values(), key=lambda g: (g["last_utc"], g["first_utc"]), reverse=True)
    items.sort(key=lambda g: (PRIORITY[g["priority"]], g.get("surface") != "root_authorized_keys"))
    return dict(state_status=status, monitor=sensor_health(state, now),
                open_findings=len(rows) if status != "unavailable" else None, group_count=len(items),
                groups=items[:limit], recent_hard=recent_events(state, 5, hard_since=now - 86400),
                hard_scope="Last 24h, up to 5 from two log tails. Response outcome unverified.")
