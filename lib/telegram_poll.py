"""Respond to the configured Telegram user's /status command."""

import json
import os
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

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


def is_status_command(update, chat_id, now):
    message = update.get("message", {})
    chat = message.get("chat", {})
    sender = message.get("from", {})
    text = message.get("text", "")
    return (
        chat.get("type") == "private"
        and chat.get("id") == chat_id
        and sender.get("id") == chat_id
        and text.strip() == "/status"
        and now - MAX_COMMAND_AGE <= message.get("date", 0) <= now + 60
    )


def read_digest(script):
    # The shell command shares the scheduled digest's rendering and data.
    try:
        result = subprocess.run(
            [script, "daily-digest", "--preview"],
            check=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        return result.stdout.strip()[:4000]
    except (OSError, subprocess.SubprocessError):
        print("Could not render on-demand digest", file=sys.stderr)
        return "Eyes Cerberus: the digest is temporarily unavailable."


def poll(chat_id, script, request):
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
                    "commands": [{"command": "status", "description": "Сводка и состояние сервера"}],
                })
                print("Telegram status command is listening")
                connected = True
            if not updates:
                # The last batch has been acknowledged. Telegram can choose a
                # lower update ID after a week without new updates.
                offset = None
            for update in updates:
                if is_status_command(update, chat_id, int(time.time())):
                    request("sendMessage", {"chat_id": chat_id, "text": read_digest(script)})
                offset = update["update_id"] + 1
        except TelegramError as exc:
            print(exc, file=sys.stderr)
            time.sleep(10)


def main():
    token = os.environ.pop("TG_TOKEN")
    chat_id = int(os.environ.pop("TG_CHAT"))
    poll(chat_id, sys.argv[1], lambda method, params, **kwargs: telegram(token, method, params, **kwargs))


if __name__ == "__main__":
    main()
