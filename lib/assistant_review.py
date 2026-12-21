"""An explicit, one-shot explanation. No tools, sessions, shell or raw log text."""
import json
import os
from pathlib import Path
import re
import stat
from urllib.request import build_opener, HTTPRedirectHandler, Request

from review import ReviewError, queue
from telemetry import doctor

INSTRUCTIONS = (
    "Ответь владельцу Linux-сервера по-русски, кратко. Сначала назови пробелы в данных. "
    "Раздели факты и предположения. Предложи две проверки без изменения сервера. "
    "Время обнаружения записи не доказывает время добавления или связь с входом. "
    "Не делай выводов о личности, взломе, доступности из сети или результате защиты. "
    "Никаких команд, ссылок, запросов секретов или советов подтвердить изменение."
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def handoff(finding):
    return ("Вставьте запрос в Codex, подключённый к MCP Eyes Cerberus на этом сервере.\n\n"
            f"Проверь monitor_health, затем review_findings с finding_id={finding}. "
            "Разбери факты, ограничения и следующие шаги без изменения сервера и раскрытия секретов.")


def summary(state, finding):
    result = queue(state, finding)
    item = result["items"][0]
    # Explicit projection. No IDs, addresses, fingerprints, paths, names or free text.
    data = {k: item[k] for k in ("category", "surface", "priority", "first_utc",
            "last_utc", "login_utc", "failures", "method") if k in item}
    data["nearby"] = [{k: row[k] for k in ("kind", "seconds_to_key_observation")}
                      for row in item["nearby"]]
    health = doctor(state)
    data.update(coverage=result["state_status"], heartbeat=health["monitor"]["heartbeat"],
                service=health["service"], ssh=health["ssh"], phase=health["phase"])
    return data


def _key(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        props = os.fstat(fd)
        if (not stat.S_ISREG(props.st_mode) or props.st_uid != os.geteuid()
                or props.st_mode & 0o077 or props.st_nlink != 1):
            raise ReviewError("Проверьте владельца и приватность файла openai.key.")
        data = stream.read(1025).strip()
    if not re.fullmatch(rb"[A-Za-z0-9._-]{10,1000}", data):
        raise ReviewError("Проверьте настройки доступа к ИИ.")
    return data.decode("ascii")


def explain(state, finding, model):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", model):
        raise ReviewError("Задайте корректную модель ИИ.")
    content = summary(state, finding)
    try:
        secret = _key(Path(os.environ["CERBERUS_CONF_DIR"]) / "openai.key")
        request = Request("https://api.openai.com/v1/responses", data=json.dumps({
            "model": model, "store": False, "max_output_tokens": 900,
            "instructions": INSTRUCTIONS, "input": json.dumps(content),
        }).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + secret})
        with build_opener(NoRedirect()).open(request, timeout=20) as response:
            result = json.loads(response.read(128 * 1024))
        text = "\n".join(part["text"] for msg in result["output"] if msg.get("type") == "message"
                         for part in msg["content"] if part.get("type") == "output_text").strip()
        if result.get("status") != "completed" or not text:
            raise ValueError
    except (OSError, KeyError, ValueError, TypeError, AttributeError, RecursionError):
        raise ReviewError("Ответ ИИ недоступен. Проверьте конфигурацию и доступность API.") from None
    return "Комментарий ИИ · сверьте с фактами на сервере\n" + text[:3200]
