"""Per-occurrence review of SOFT findings. Nothing here edits system settings."""
import argparse
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from observations import PRIORITY, advice, classify, open_rows, sensor_health, utc

ID = re.compile(r"[0-9a-f]{20}")
UNIT = re.compile(r"[a-zA-Z0-9_.@:-]{1,160}\.service")
SERVICES = ("units", "units_running")
SURFACES = (*SERVICES, "root_authorized_keys")
REASONS = ("deployment", "maintenance", "verified")
WINDOW = 900


class ReviewError(Exception):
    """Fixed messages only. Raw details must never reach the bot."""


def identifier(first, category, detail):
    return hashlib.sha256(f"{first}\0{category}\0{detail}".encode()).hexdigest()[:20]


def version(surface, raw):
    return hashlib.sha256(surface.encode() + b"\0" + raw).hexdigest()


def candidate(category, detail):
    if category != "persistence" or not detail.startswith("new in "):
        return None
    surface, sep, value = detail[7:].partition(": ")
    if not sep or surface not in SURFACES or not re.fullmatch(r"[ -~]{1,8192}", value):
        return None
    if surface in SERVICES:
        name, space, status = value.partition(" ")
        if not UNIT.fullmatch(name) or name.startswith("-"):
            return None
        if surface == "units" and not re.fullmatch(r"[a-z-]{1,32}", status):
            return None
        if surface == "units_running" and space:
            return None
    elif value.lstrip().startswith("#") or " " not in value.strip():
        return None
    return surface, value


def fingerprint(raw):
    try:
        proc = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"],
                              input=raw + b"\n", capture_output=True, timeout=3, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.fullmatch(rb"\d+ (SHA256:[A-Za-z0-9+/=]{43,44}) [^\n]*\n?", proc.stdout)
    return found[1].decode() if found else None


def _card(row, audience):
    first, last, category, detail = row
    item = classify(category, detail)
    level, action = advice(item)
    item.update(id=identifier(first, category, detail), first_utc=utc(first), last_utc=utc(last),
                priority=level, next_check=action, review="inspect")
    target = candidate(category, detail)
    if target:
        surface, value = target
        if surface in SERVICES:
            item["review"] = "unit_state"
            if audience != "assistant":
                item["unit_state"] = value
        elif audience == "local":
            fp = fingerprint(value.encode())
            if fp:
                item.update(review="local_key", fingerprint=fp, line_sha256=hashlib.sha256(value.encode()).hexdigest())
    if category == "ssh_login_after_failures" and "peer_ref" in item:
        match = re.fullmatch(r"peer=\S+ login=(\d{1,10}) method=(password|publickey|keyboard-interactive(?:/pam)?) failures=(\d{1,5})", detail, re.ASCII)
        if match and 0 < int(match[1]) <= first and 0 < int(match[3]) <= 4096:
            item.update(login_utc=utc(int(match[1])), method=match[2], failures=int(match[3]))
    return item


def _related(item, items):
    """Compare login time with time first observed, never assert causation."""
    is_login = "login_utc" in item
    if not is_login and item.get("surface") != "root_authorized_keys":
        return []
    nearby = []
    for other in items:
        login, key = (item, other) if is_login else (other, item)
        if "login_utc" not in login or key.get("surface") != "root_authorized_keys":
            continue
        diff = datetime.fromisoformat(key["first_utc"]) - datetime.fromisoformat(login["login_utc"])
        if 0 <= diff.total_seconds() <= WINDOW:
            nearby.append(dict(id=other["id"], kind="root_key" if is_login else "ssh_login",
                               seconds_to_key_observation=int(diff.total_seconds())))
    return sorted(nearby, key=lambda x: x["seconds_to_key_observation"])[:5]


def queue(state, finding=None, *, audience="assistant", offset=0, limit=10, now=None):
    if finding is not None and not ID.fullmatch(finding):
        raise ReviewError("Нужен ID из списка открытых наблюдений.")
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 50:
        raise ReviewError("Проверьте диапазон списка.")
    rows, status = open_rows(state)
    items = [_card(row, "telegram" if audience == "local" else audience) for row in rows]
    items.sort(key=lambda i: i["first_utc"], reverse=True)
    items.sort(key=lambda i: (PRIORITY[i["priority"]], i.get("surface") != "root_authorized_keys"))
    if finding:
        shown = [i for i in items if i["id"] == finding]
        if len(shown) != 1:
            raise ReviewError("Наблюдение недоступно или уже закрыто. Обновите список.")
    else:
        shown = items[offset:offset + limit]
    if audience == "local":
        selected = {i["id"]: i for i in shown if i.get("surface") == "root_authorized_keys"}
        if selected:
            for row in rows:
                key = identifier(row[0], row[2], row[3])
                if key in selected:
                    selected[key].update(_card(row, audience))
    for item in shown:
        item["nearby"] = _related(item, items)
    return dict(monitor=sensor_health(state, now), state_status=status, total=len(items),
                offset=offset, items=shown)


def label(item):
    if "unit_state" in item:
        return item["unit_state"] + (" · running" if item["surface"] == "units_running" else "")
    return item.get("surface") or (
        f"TCP/{item['port']}" if "port" in item else item["title"])


def render(result, detailed=False):
    lines = []
    if result["state_status"] != "ok" or result["monitor"]["heartbeat"] != "fresh":
        lines.append("Сведения могут быть неполными. Проверьте doctor.")
    if not detailed:
        lines.append(f"Открытые наблюдения · {result['total']} в доступных данных")
    for item in result["items"]:
        lines.append(f"{item['id']}  {item['priority']}  {label(item)} · {item['first_utc'][:16]} UTC")
        if "fingerprint" in item:
            lines.append("  " + item["fingerprint"] + " · отдельно проверьте опции ключа")
            if detailed:
                lines.append("  SHA256 всей строки без перевода строки · " + item["line_sha256"])
        if not detailed:
            continue
        lines.append(f"Последнее наблюдение {item['last_utc'][:19]} UTC")
        if "peer_ref" in item:
            lines.append(f"Адрес соединения #{item['peer_ref']} может принадлежать посреднику.")
        if "login_utc" in item:
            lines.append(f"Вход {item['login_utc'][:19]} UTC ({item['method']}) после {item['failures']} отказов.")
        for other in item["nearby"]:
            lines.append(f"Между входом SSH и обнаружением записи ключа root прошло "
                         f"{other['seconds_to_key_observation']} с. См. {other['id']}.")
        if item["nearby"]:
            lines.append("Совпадение по времени. Кто добавил ключ и когда, неизвестно.")
        lines.append(item["next_check"])
        if item["review"] == "unit_state":
            lines.append("Решение касается только показанного состояния службы. Содержимое её файла не сверялось.")
    return "\n".join(lines)


def _replace(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def _load(path):
    if not path.exists():
        return {}
    if path.is_symlink() or path.stat().st_size > 2 * 1024 * 1024:
        raise ReviewError("Файл решений недоступен.")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or any(not re.fullmatch("[a-f0-9]{64}", k) or v not in SURFACES
                                         for k, v in data.items()):
        raise ReviewError("Проверьте файл решений.")
    return data


def _save(path, data):
    raw = json.dumps(data, sort_keys=True).encode()
    if len(raw) > 2 * 1024 * 1024:
        raise ReviewError("Достигнут лимит решений.")
    _replace(path, raw)


def reconcile(state, snapshot, dry_run):
    """Filter the private scratch copy only. Missing rows retire prior decisions."""
    path = state / "baseline/reviewed.json"
    active = _load(path)
    retained = {}
    for surface in set(active.values()):
        current = snapshot / surface
        original = current.read_bytes()
        kept = []
        for raw in original.split(b"\n"):
            key = version(surface, raw)
            if active.get(key) == surface:
                retained[key] = surface
            else:
                kept.append(raw)
        filtered = b"\n".join(kept)
        if filtered != original:
            _replace(current, filtered)
    if not dry_run and retained != active:
        _save(path, retained)


def _verify(surface, value):
    raw = value.encode()
    if surface == "root_authorized_keys":
        private = Path(os.environ.get("ROOT_AUTHORIZED_KEYS", "/root/.ssh/authorized_keys"))
        if private.is_symlink() or not private.is_file() or private.stat().st_size > 2 * 1024 * 1024:
            raise ReviewError("Не удалось сверить файл ключей.")
        return private.read_bytes().split(b"\n").count(raw) == 1 and fingerprint(raw) is not None
    args = ["list-unit-files"] if surface == "units" else ["list-units", "--state=running"]
    output = subprocess.run(["systemctl", *args, "--type=service", "--no-legend", "--no-pager"],
                            capture_output=True, timeout=6, check=True).stdout
    fields = 2 if surface == "units" else 1
    return sum(b" ".join(line.split()[:fields]) == raw for line in output.splitlines()) == 1


def _record(path, payload):
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "ab") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink != 1:
            raise ReviewError("Журнал недоступен.")
        stream.write(payload + b"\n")
        stream.flush()
        os.fsync(fd)


def accept(state, finding, reason, *, telegram=False):
    """Serialize with sensor passes. Re-read state and live object under the lock."""
    if not ID.fullmatch(finding) or reason not in REASONS or os.environ.get("DRY_RUN") == "1":
        raise ReviewError("Проверьте ID, причину и режим работы.")
    if not shutil.which("flock"):
        raise ReviewError("Для подтверждения нужен flock.")
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReviewError("Идёт проверка. Повторите после её завершения.") from None
        path = state / "alert_state.tsv"
        rows, status = open_rows(state)
        health = sensor_health(state)
        if (status != "ok" or path.is_symlink() or health["heartbeat"] != "fresh"
                or health.get("response_mode") == "dry_run" or (state / "starting").exists()):
            raise ReviewError("Сводка неполная или устарела. Проверьте doctor.")
        matches = [r for r in rows if identifier(r[0], r[2], r[3]) == finding]
        if len(matches) != 1:
            raise ReviewError("Наблюдение уже закрыто или недоступно.")
        first, seen, category, detail = matches[0]
        target = candidate(category, detail)
        if not target or (telegram and target[0] not in SERVICES):
            raise ReviewError("Этот тип наблюдения нельзя подтвердить здесь.")
        surface, value = target
        current = int(time.time())
        if not 0 <= current - seen <= 3600 or not _verify(surface, value):
            raise ReviewError("Запись изменилась или устарела. Сверьте заново.")
        ref = state / "baseline" / surface
        if not ref.is_file() or ref.is_symlink() or value.encode() in ref.read_bytes().split(b"\n"):
            raise ReviewError("Сначала проверьте исходный эталон.")
        raw = path.read_bytes()
        lines = raw.split(b"\n")
        suffix = f"\t{seen}\t{first}\t{category}|{detail}".encode()
        keep = [line for line in lines if not line.endswith(suffix)]
        if len(lines) - len(keep) != 1:
            raise ReviewError("Состояние изменилось. Обновите список.")
        decisions = state / "baseline/reviewed.json"
        active = _load(decisions)
        key = version(surface, value.encode())
        actor = "telegram-owner" if telegram else f"local-uid-{os.getuid()}"
        if not telegram and re.fullmatch(r"[0-9]{1,10}", os.environ.get("SUDO_UID", "")):
            actor += "-sudo-" + os.environ["SUDO_UID"]

        def audit(action):
            event = dict(ts=utc(current), severity="SOFT", category=action, pid="-",
                         detail=f"{surface} id={finding} actor={actor} reason={reason} version={key}")
            _record(state / "events.jsonl", json.dumps(event).encode())
        audit("review_requested")
        # Prepare the new open list first. A failed baseline write must never
        # silently suppress an alert, even when the disk has filled up.
        _replace(path, b"\n".join(keep))
        try:
            _save(decisions, {**active, key: surface})
        except (OSError, ReviewError):
            _replace(path, raw)
            raise
        try:
            audit("accepted")
            _record(state / "alert_history.tsv", f"{current}\tclosed\tpersistence".encode())
        except (OSError, ReviewError):
            return f"Принято {finding}. Журнал неполный. Проверьте место на диске и события."
    finally:
        os.close(fd)
    return f"Принято {finding} · {surface}. Остальные наблюдения и настройки сервера не изменялись."


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("state", type=Path)
    sub = parser.add_subparsers(dest="cmd", required=True)
    show = sub.add_parser("open")
    show.add_argument("id", nargs="?")
    show.add_argument("--offset", type=int, default=0)
    show.add_argument("--json", action="store_true")
    approve = sub.add_parser("accept")
    approve.add_argument("id")
    approve.add_argument("--reason", choices=REASONS, required=True)
    check = sub.add_parser("reconcile")
    check.add_argument("snapshot", type=Path)
    check.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.cmd == "reconcile":
        reconcile(args.state, args.snapshot, args.dry_run)
    elif args.cmd == "accept":
        print(accept(args.state, args.id, args.reason))
    else:
        data = queue(args.state, args.id, audience="local", offset=args.offset, limit=20)
        print(json.dumps(data, ensure_ascii=False) if args.json else render(data, bool(args.id)))
        if not args.json and not args.id and data["total"] > args.offset + 20:
            print(f"Далее · cerberus open --offset {args.offset + 20}")


if __name__ == "__main__":
    try:
        main()
    except ReviewError as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Не удалось завершить операцию. Проверьте состояние и журнал решений.")
