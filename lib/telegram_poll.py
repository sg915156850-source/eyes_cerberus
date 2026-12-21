"""Answer the configured Telegram user with read-only host data."""

import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# Isolated Python deliberately leaves the script directory off sys.path.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from telemetry import (SERVICES, disk_snapshot, disk_text, doctor, doctor_text, event_text,
                       explain_event, service_snapshot, sources_text, status_text, triage_text)
from observations import recent_events, ssh_sources, triage

POLL_SECONDS = 25
MAX_COMMAND_AGE = 300


class TelegramError(Exception):
    """Report API errors without including a request URL or token."""


def telegram(token, method, parameters, timeout=10):
    request = Request(
        f"https://api.telegram.org/bot{token}/{method}",
        data=json.dumps(parameters).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.load(response)
    except HTTPError as exc:
        raise TelegramError(f"{method}: HTTP {exc.code}") from None
    except (URLError, OSError, ValueError):
        raise TelegramError(f"{method}: request unavailable") from None
    if not result.get("ok"):
        raise TelegramError(f"{method}: Telegram rejected request")
    return result["result"]


def owner_text(update, chat_id, now):
    message = update.get("message", {})
    chat = message.get("chat", {})
    sender = message.get("from", {})
    text = message.get("text", "")
    date = message.get("date")
    if (
        chat.get("type") == "private"
        and chat.get("id") == chat_id
        and sender.get("id") == chat_id
        and isinstance(date, int)
        and now - MAX_COMMAND_AGE <= date <= now + 60
        and isinstance(text, str)
    ):
        text = text.strip().casefold()
        if 0 < len(text) <= 300:
            return text
    return None


HELP = (
    "Я могу показать состояние сервера, диск и последние события.\n"
    "/status — сводка · /disk — диск · /alerts — события\n"
    "/triage — что проверить · /sources — адреса SSH · /doctor — проверка мониторинга"
)


def answer(text, state):
    words = set(re.findall(r"[a-zа-яё0-9_-]+", text))
    if text == "/sources":
        return sources_text(ssh_sources(state, reveal=True))
    if text == "/doctor":
        return doctor_text(doctor(state))
    if text == "/triage" or text.rstrip("?") in ("что проверить", "что важно", "есть ли угрозы"):
        return triage_text(triage(state))
    if (text in {"/status", "как сервер", "как сервер?", "что с сервером?"}
            or words & {"нагрузка", "память", "памяти", "оперативки"}):
        return status_text(state)
    if text == "/disk" or words & {"диск", "диске", "диска", "места", "место"}:
        if words & {"сутки", "вчера", "заняло", "освободилось"}:
            return disk_text(disk_snapshot()) + " Истории размера каталогов пока нет; могу показать текущее место."
        return disk_text(disk_snapshot())
    if text == "/alerts" or words & {"события", "предупреждение", "предупреждения", "тревога", "тревоги"}:
        limit = 1 if words & {"последнее", "значит", "почему"} else 5
        events = recent_events(state, limit)
        if not events:
            return "В последних журналах Eyes Cerberus событий нет."
        return "Последние события Eyes Cerberus\n\n" + "\n\n".join(
            f"{event_text(event)}\n{explain_event(event)}" for event in events
        )
    for service in SERVICES:
        names = {service, SERVICES[service][0].casefold()}
        names.update(SERVICES[service][2])
        if words & names and words & {"статус", "работает", "запущен", "жив", "состояние"}:
            info = service_snapshot(service)
            return f"{info['name']}: {info['status_text']}."
    return HELP


def poll(chat_id, state, request):
    offset = None
    connected = False
    while True:
        params = {"allowed_updates": ["message"], "timeout": POLL_SECONDS if connected else 0}
        if offset is not None:
            params["offset"] = offset
        try:
            updates = request("getUpdates", params, timeout=POLL_SECONDS + 10)
            if not connected:
                request("setMyCommands", {
                    "scope": {"type": "chat", "chat_id": chat_id},
                    "commands": [
                        {"command": "status", "description": "Сводка и состояние сервера"},
                        {"command": "triage", "description": "Какие изменения проверить в первую очередь"},
                        {"command": "sources", "description": "Адреса и результаты входов SSH за 15 минут"},
                        {"command": "doctor", "description": "Работают ли проверки"},
                        {"command": "disk", "description": "Свободное место на диске"},
                        {"command": "alerts", "description": "Последние события"},
                    ],
                })
                print("Telegram read-only commands are listening")
                connected = True
            if not updates:
                # The last batch has been acknowledged. Telegram can choose a
                # lower update ID after a week without new updates.
                offset = None
            for update in updates:
                text = owner_text(update, chat_id, int(time.time()))
                if text is not None:
                    try:
                        response = answer(text, state)
                    except (OSError, ValueError):
                        print("Could not read host telemetry", file=sys.stderr)
                        response = "Часть данных сервера сейчас недоступна. Попробуй ещё раз позже."
                    request("sendMessage", {"chat_id": chat_id, "text": response[:4000]})
                offset = update["update_id"] + 1
        except TelegramError as exc:
            print(exc, file=sys.stderr)
            time.sleep(10)


def main():
    token = os.environ.pop("TG_TOKEN")
    chat_id = int(os.environ.pop("TG_CHAT"))
    poll(chat_id, Path(sys.argv[1]), lambda method, params, **kwargs: telegram(token, method, params, **kwargs))


if __name__ == "__main__":
    main()
