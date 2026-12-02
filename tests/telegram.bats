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
   "$4" == */cerberus.sh && "$CERBERUS_STATE_DIR" == "$TEST_TMP/state" ]]
SHIM
  printf 'NOTIFY_METHOD=telegram\nTG_TOKEN=1234:test-token\nTG_CHAT=1234\n' > "$CERBERUS_CONF_DIR/cerberus.env"
  run "$REPO_ROOT/cerberus.sh" telegram-poll
  [ "$status" -eq 0 ]
}

@test "Telegram polling only answers fresh status requests from the configured private chat" {
  command -v python3 >/dev/null || skip "python3 not installed"
  run env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/lib" python3 - <<'PY'
import os
import time
from pathlib import Path
from unittest.mock import patch

from telegram_poll import poll, read_digest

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
        update(53, text="/start"),
        update(54, text="/status arbitrary text"),
        update(55, date=now - 301),
        update(56),
    ],
    [],
])
requests = []

def request(method, params, timeout=None):
    requests.append((method, params))
    return next(batches) if method == "getUpdates" else True

try:
    with patch("telegram_poll.read_digest", wraps=read_digest) as digest:
        poll(chat_id, Path(os.environ["REPO_ROOT"]) / "cerberus.sh", request)
except StopIteration:
    pass

assert digest.call_count == 1
sent = [params for method, params in requests if method == "sendMessage"]
assert len(sent) == 1
assert sent[0]["chat_id"] == chat_id
assert "CPU load (1/5/15 min):" in sent[0]["text"]
assert "Local disk space:" in sent[0]["text"]
assert [params.get("offset") for method, params in requests if method == "getUpdates"] == [None, 57, None]
assert [params["scope"] for method, params in requests if method == "setMyCommands"] == [
    {"type": "chat", "chat_id": chat_id}
]
PY
  [ "$status" -eq 0 ]
}
