#!/usr/bin/env bats

setup() {
  load helper
  cerberus_setup
}

@test "Telegram listener validates the destination and starts the polling process" {
  printf 'NOTIFY_METHOD=telegram\nTG_TOKEN=1234:test-token\nTG_CHAT=@channel\n' > "$CERBERUS_CONF_DIR/cerberus.env"
  run "$REPO_ROOT/cerberus.sh" telegram-poll
  [ "$status" -ne 0 ]
  [[ "$output" == *"private Telegram chat ID"* ]]
  [[ "$output" != *"test-token"* ]]

  _write_shim python3 <<'SHIM'
#!/usr/bin/env bash
[[ "$TG_TOKEN" == '1234:test-token' && "$TG_CHAT" == '1234' &&
   "$1" == '-I' && "$2" == '-u' && "$3" == */lib/telegram_poll.py &&
   "$4" == "$TEST_TMP/state" && "$CERBERUS_STATE_DIR" == "$TEST_TMP/state" ]]
SHIM
  printf 'NOTIFY_METHOD=telegram\nTG_TOKEN=1234:test-token\nTG_CHAT=1234\n' > "$CERBERUS_CONF_DIR/cerberus.env"
  run "$REPO_ROOT/cerberus.sh" telegram-poll
  [ "$status" -eq 0 ]
}

@test "Telegram polling only answers the owner and supports read-only questions" {
  command -v python3 >/dev/null || skip "python3 not installed"
  run env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/lib" python3 - <<'PY'
import os
import time
from pathlib import Path
from unittest.mock import patch

from telegram_poll import SERVICES, answer, poll
SERVICES["example"] = ("Example", "example.service", ())

chat_id = 1234
now = int(time.time())

def update(update_id, sender=chat_id, chat=chat_id, kind="private", text="/status", date=now):
    return {"update_id": update_id, "message": {
        "from": {"id": sender}, "chat": {"id": chat, "type": kind},
        "text": text, "date": date,
    }}

batches = iter([
    [
        update(50, sender=9876),
        update(51, chat=9876),
        update(52, kind="group"),
        update(53, date=now - 301),
        update(54, text="Сколько места на диске?"),
        update(55, text="Что значит последнее предупреждение?"),
        update(56, text="Работает ли Example?"),
        update(57, text="/restart example"),
        update(58),
    ],
    [],
])
requests = []

def request(method, params, timeout=None):
    requests.append((method, params))
    return next(batches) if method == "getUpdates" else True

state = Path(os.environ["CERBERUS_STATE_DIR"])
state.mkdir(exist_ok=True)
(state / "events.jsonl").write_text(
    '{"ts":"2026-12-04T20:00:00+00:00","severity":"SOFT","category":"new_listener",'
    '"detail":"new LISTEN port 8080 raw-secret-argv"}\n'
)
try:
    with patch("telegram_poll.service_snapshot", return_value={"name": "Example", "status_text": "работает"}) as service:
        poll(chat_id, state, request)
except StopIteration:
    pass

service.assert_called_once_with("example")
sent = [params for method, params in requests if method == "sendMessage"]
assert len(sent) == 5
assert all(params["chat_id"] == chat_id for params in sent)
assert "Основной диск" in sent[0]["text"]
assert "8080/TCP" in sent[1]["text"]
assert "raw-secret-argv" not in sent[1]["text"]
assert sent[2]["text"] == "Example: работает."
assert "Я могу показать" in sent[3]["text"]
assert "Нагрузка" in sent[4]["text"]
assert "Истории размера каталогов пока нет" in answer("Что заняло диск за сутки?", state)
assert [params.get("offset") for method, params in requests if method == "getUpdates"] == [None, 59, None]
assert [params["scope"] for method, params in requests if method == "setMyCommands"] == [
    {"type": "chat", "chat_id": chat_id}
]
PY
  [ "$status" -eq 0 ]
}
