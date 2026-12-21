#!/usr/bin/env bats

setup() {
  load helper
  cerberus_setup
  cerberus_load
  fixture systemctl_other active

  _write_shim curl <<'SHIM'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$FIXTURE_DIR/curl.args"
cat > "$FIXTURE_DIR/curl.stdin"
printf '%s' "${CURL_HTTP_STATUS:-200}"
exit "${CURL_EXIT_STATUS:-0}"
SHIM
}

@test "notify-test reports local-only and incomplete configurations" {
  run "$REPO_ROOT/cerberus.sh" notify-test
  [ "$status" -eq 1 ]
  [[ "$output" == *"external notifications are disabled"* ]]
  printf 'NOTIFY_METHOD=telegram\n' > "$CONFIG_FILE"
  run "$REPO_ROOT/cerberus.sh" notify-test
  [ "$status" -eq 1 ]
  [[ "$output" == *TG_TOKEN* ]]
  [ ! -e "$FIXTURE_DIR/curl.args" ]
}

@test "notify-test succeeds for Telegram and fails for rejected or unavailable delivery" {
  printf 'NOTIFY_METHOD=telegram\nTG_TOKEN=test-token\nTG_CHAT=test-chat\n' > "$CONFIG_FILE"
  run "$REPO_ROOT/master.sh" notify-test
  [ "$status" -eq 0 ]
  [[ "$output" == *"accepted by telegram"* ]]
  [[ "$(tr '\0' '\n' < "$FIXTURE_DIR/curl.args")" == *"text=Cerberus TEST: Test notification from"* ]]

  ! grep -aq test-token "$FIXTURE_DIR/curl.args"
  grep -q 'bottest-token/sendMessage' "$FIXTURE_DIR/curl.stdin"
  grep -q 'chat_id=test-chat' "$FIXTURE_DIR/curl.stdin"

  CURL_HTTP_STATUS=403 run "$REPO_ROOT/cerberus.sh" notify-test
  [ "$status" -eq 1 ]
  [[ "$output" == *"HTTP 403"* ]]
  [[ "$output" != *"test-token"* ]]

  CURL_EXIT_STATUS=28 CURL_HTTP_STATUS=000 run "$REPO_ROOT/cerberus.sh" notify-test
  [ "$status" -eq 1 ]
}

@test "the daily digest counts rotations and tracks findings that close between runs" {
  local now
  now="$(date +%s)"
  CERBERUS_NOW="$(( now - 90000 ))" alert_state_load
  handle_finding "SOFT|stale|-|stale"
  CERBERUS_NOW="$(( now - 90000 ))" alert_state_save

  CERBERUS_NOW="$(( now - 7200 ))" alert_state_load
  handle_finding "SOFT|persistence|-|private file"
  alert_state_save
  mv "$ALERT_HISTORY" "$ALERT_HISTORY.1"

  CERBERUS_NOW="$(( now - 1800 ))" alert_state_load
  handle_finding "SOFT|high_cpu|-|private command"
  handle_finding "SOFT|high_cpu|-|private command"
  alert_state_save
  emit_event HARD daemon_down - "test"
  sig test.txt hello

  run "$REPO_ROOT/cerberus.sh" daily-digest --preview
  [ "$status" -eq 0 ]
  [[ "$output" == *"Daemon: active"* ]]
  [[ "$output" =~ Signatures:\ [a-f0-9]{12} ]]
  [[ "$output" == *"Open SOFT (last scan): 1"* ]]
  [[ "$output" == *"New SOFT: 2"* && "$output" == *"persistence: 1"* && "$output" == *"high_cpu: 1"* ]]
  [[ "$output" == *"Closed SOFT: 2"* && "$output" == *"stale: 1"* ]]
  [[ "$output" == *"HARD events: 1 (daemon_down: 1)"* ]]
  [[ "$output" == *"CPU load (1/5/15 min):"* && "$output" == *"Memory available:"* ]]
  [[ "$output" == *"Uptime:"* && "$output" == *"Local disk space:"* ]]
  [[ "$output" != *private* ]]
  [ ! -e "$FIXTURE_DIR/curl.args" ]
}

@test "a webhook receives valid JSON with the full multiline digest" {
  printf 'NOTIFY_METHOD=webhook\nWEBHOOK_URL=https://example.invalid/digest\n' > "$CONFIG_FILE"
  run "$REPO_ROOT/cerberus.sh" daily-digest
  [ "$status" -eq 0 ]
  run bash -c 'tr "\0" "\n" < "$FIXTURE_DIR/curl.args" | jq -Rr "fromjson? | objects | .text"'
  [ "$status" -eq 0 ]
  [[ "$output" == *$'HARD events: 0\nCPU load'* ]]
  [[ "$output" == *"Local disk space:"* ]]
  [[ "$output" == *$'Daemon: active\nSignatures: none\n'* ]]
}

@test "Telegram groups SOFT findings and sends immediate Russian HARD alerts without raw evidence" {
  printf 'NOTIFY_METHOD=telegram\nTG_TOKEN=test-token\nTG_CHAT=test-chat\n' > "$CONFIG_FILE"
  source "$CONFIG_FILE"
  alert_state_load
  handle_finding "SOFT|new_listener|-|new LISTEN port 8080 raw-secret-argv"
  alert_state_save
  [ ! -e "$FIXTURE_DIR/curl.args" ]
  [[ "$(cat "$EVENTS_LOG")" == *"raw-secret-argv"* ]]

  run "$REPO_ROOT/cerberus.sh" daily-digest --telegram-preview
  [ "$status" -eq 0 ]
  [[ "$output" == *"новых наблюдений — 1"* ]]
  [[ "$output" == *"Новый слушающий TCP-порт: 1"* ]]
  [[ "$output" != *"raw-secret-argv"* ]]
  [ ! -e "$FIXTURE_DIR/curl.args" ]

  run "$REPO_ROOT/cerberus.sh" daily-digest
  [ "$status" -eq 0 ]
  [[ "$(tr '\0' '\n' < "$FIXTURE_DIR/curl.args")" == *"Основной диск: свободно"* ]]

  emit_event HARD daemon_down - "pii-and-secret"
  local sent
  sent="$(tr '\0' '\n' < "$FIXTURE_DIR/curl.args")"
  [[ "$sent" == *"Критическое событие"* ]]
  [[ "$sent" == *"Eyes Cerberus остановился с ошибкой"* ]]
  [[ "$sent" != *"pii-and-secret"* ]]

  TG_SOFT_DIGEST_ONLY=0 emit_event SOFT new_listener - "new LISTEN port 8081 private-argv"
  sent="$(tr '\0' '\n' < "$FIXTURE_DIR/curl.args")"
  [[ "$sent" == *"8081/TCP"* ]]
  [[ "$sent" != *"private-argv"* ]]
}

@test "the installer warns on local-only notification settings and includes the digest timer" {
  run "$REPO_ROOT/install.sh" --dry-run --conf-dir "$CERBERUS_CONF_DIR"
  [ "$status" -eq 0 ]
  [[ "$output" == *"external notifications require a configured channel"* ]]
  [[ "$output" == *"eyes-cerberus-digest.timer"* ]]

  printf 'export NOTIFY_METHOD="telegram" # chosen channel\n' > "$CONFIG_FILE"
  run "$REPO_ROOT/install.sh" --dry-run --conf-dir "$CERBERUS_CONF_DIR"
  [ "$status" -eq 0 ]
  [[ "$output" != *"external notifications require a configured channel"* ]]
}
