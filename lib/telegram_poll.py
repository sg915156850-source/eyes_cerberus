"""Answer the configured Telegram user with host summaries and optional review actions."""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# Isolated Python deliberately leaves the script directory off sys.path.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from telemetry import (SERVICES, disk_snapshot, disk_text, doctor, doctor_text, event_text,
                       explain_event, service_snapshot, sources_text, status_text, triage_text)
from assistant_review import explain, handoff
from review import ID, ReviewError, accept, label, queue, render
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
    "/open — разбор каждого наблюдения\n"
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


def button(title, action):
    return {"text": title, "callback_data": action}


def owner_callback(query, chat_id, now):
    if not isinstance(query, dict):
        return None
    msg = query.get("message") or {}
    chat = msg.get("chat") or {}
    data = query.get("data")
    date = msg.get("date")
    if (chat.get("type") == "private" and chat.get("id") == chat_id
            and (query.get("from") or {}).get("id") == chat_id
            and (msg.get("from") or {}).get("is_bot") is True
            and isinstance(data, str) and len(data) <= 64 and isinstance(date, int)
            and now - (86400 if data.startswith("view:") else MAX_COMMAND_AGE) <= date <= now + 60):
        return data
    return None


class ReviewMenu:
    """One private owner per bot. A confirmation expires or is consumed once."""

    def __init__(self, state):
        self.state = state
        self.allow = os.environ.get("TG_ALLOW_ACCEPT") == "1" and os.environ.get("DRY_RUN") != "1"
        self.model = os.environ.get("TG_AI_MODEL", "")
        self.pending = None
        self.last_request = None

    def show(self, offset):
        data = queue(self.state, audience="telegram", offset=offset, limit=6)
        buttons = [[button(f"{i['priority']} · {label(i)[:45]} · {i['id'][:5]}", "view:" + i["id"])]
                   for i in data["items"]]
        nav = []
        if offset:
            nav.append(button("Назад", f"list:{max(0, offset - 6)}"))
        if offset + 6 < data["total"]:
            nav.append(button("Далее", f"list:{offset + 6}"))
        if nav:
            buttons.append(nav)
        return render(data), buttons

    def handle(self, action):
        if re.fullmatch(r"list:[0-9]{1,6}", action):
            self.pending = None
            return self.show(int(action[5:]))
        if action.startswith("confirm:"):
            current = self.pending
            self.pending = None
            if not current or action != current[0] or time.monotonic() > current[1]:
                raise ReviewError("Подтверждение истекло. Откройте /open.")
            _, _, kind, finding = current
            if kind == "approve" and self.allow:
                return accept(self.state, finding, "verified", telegram=True), []
            if kind == "ai" and self.model:
                if self.last_request is not None and time.monotonic() - self.last_request < 60:
                    raise ReviewError("Следующий запрос ИИ доступен через минуту.")
                self.last_request = time.monotonic()
                return explain(self.state, finding, self.model), []
            raise ReviewError("Функция отключена.")
        kind, _, finding = action.partition(":")
        if not ID.fullmatch(finding):
            raise ReviewError("Обновите список через /open.")
        data = queue(self.state, finding, audience="telegram")
        item = data["items"][0]
        self.pending = None
        permitted = self.allow and item["review"] == "unit_state" and data["state_status"] == "ok"
        if kind == "view":
            buttons = [[button("Разобрать с ИИ" if self.model else "Запрос для Codex", "ai:" + finding)]]
            for other in item["nearby"]:
                buttons.append([button("Событие рядом · " + other["id"][:8], "view:" + other["id"])])
            if permitted:
                buttons.append([button("Проверить перед подтверждением", "approve:" + finding)])
            buttons.append([button("Все наблюдения", "list:0")])
            return render(data, True), buttons
        if kind == "ai" and not self.model:
            return handoff(finding), []
        if kind == "approve" and permitted:
            question = (f"Принять только {label(item)} · {finding} как проверенное состояние? "
                        "Это скроет повторения, пока запись не исчезнет из снимка. Служба не изменится.")
            title = "Подтверждаю проверку"
        elif kind == "ai" and self.model:
            question = (f"Отправить сводку {finding} в OpenAI? Будут отправлены тип, время, "
                        "число отказов и метод SSH при наличии, интервалы и состояние мониторинга. "
                        "API может тарифицироваться.")
            title = "Запросить ответ"
        else:
            raise ReviewError("Действие недоступно.")
        token = "confirm:" + secrets.token_hex(12)
        self.pending = token, time.monotonic() + 60, kind, finding
        return question, [[button(title, token), button("Отмена", "view:" + finding)]]


def review_response(menu, action):
    try:
        return menu.handle(action)
    except ReviewError as exc:
        return str(exc), []
    except (OSError, ValueError, subprocess.SubprocessError):
        return "Не удалось завершить запрос. Проверьте /doctor и локальный журнал.", []


def poll(chat_id, state, request):
    menu = ReviewMenu(state)
    offset = None
    connected = False
    while True:
        params = {"allowed_updates": ["message", "callback_query"], "timeout": POLL_SECONDS if connected else 0}
        if offset is not None:
            params["offset"] = offset
        try:
            updates = request("getUpdates", params, timeout=POLL_SECONDS + 10)
            if not connected:
                request("setMyCommands", {
                    "scope": {"type": "chat", "chat_id": chat_id},
                    "commands": [
                        {"command": "open", "description": "Разобрать отдельное наблюдение"},
                        {"command": "status", "description": "Сводка и состояние сервера"},
                        {"command": "triage", "description": "Какие изменения проверить в первую очередь"},
                        {"command": "sources", "description": "Адреса и результаты входов SSH за 15 минут"},
                        {"command": "doctor", "description": "Работают ли проверки"},
                        {"command": "disk", "description": "Свободное место на диске"},
                        {"command": "alerts", "description": "Последние события"},
                    ],
                })
                print("Telegram private commands are listening")
                connected = True
            if not updates:
                # The last batch has been acknowledged. Telegram can choose a
                # lower update ID after a week without new updates.
                offset = None
            for update in updates:
                now = int(time.time())
                query = update.get("callback_query")
                text = owner_text(update, chat_id, now)
                action = owner_callback(query, chat_id, now)
                if action:
                    try:
                        request("answerCallbackQuery", {"callback_query_id": query["id"]})
                    except TelegramError:
                        # Telegram may reject an old callback. Never retry a write
                        # or billable action because a previous update was stale.
                        offset = update["update_id"] + 1
                        continue
                elif text == "/open":
                    action = "list:0"
                elif text and text.startswith("/open "):
                    action = "view:" + text[6:].strip()
                buttons = []
                if action:
                    response, buttons = review_response(menu, action)
                elif text is not None:
                    try:
                        response = answer(text, state)
                    except (OSError, ValueError):
                        print("Could not read host telemetry", file=sys.stderr)
                        response = "Часть данных сервера сейчас недоступна. Попробуй ещё раз позже."
                else:
                    response = None
                if response:
                    outbound = {"chat_id": chat_id, "text": response[:4000],
                                "link_preview_options": {"is_disabled": True}}
                    if buttons:
                        outbound["reply_markup"] = {"inline_keyboard": buttons}
                    request("sendMessage", outbound)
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
