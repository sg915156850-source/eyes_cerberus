#!/usr/bin/env bats

setup() {
  load helper
  cerberus_setup
  cerberus_load
  fixture systemctl_unit_files "web.service enabled" "queue.service enabled"
  fixture systemctl_units_running "web.service"
  fixture crontab_out ""
  : > "$BASELINE_DIR/units"
  : > "$BASELINE_DIR/units_running"
  : > "$BASELINE_DIR/root_authorized_keys"
  NOW="$(date +%s)"
  printf '%s\t3.1.0\t30\t0\t0\t1\n' "$NOW" > "$STATE_DIR/heartbeat"
  alert_state_load
  handle_finding "SOFT|persistence|-|new in units: web.service enabled"
  handle_finding "SOFT|persistence|-|new in units: queue.service enabled"
  alert_state_save
  ID="$("$REPO_ROOT/master.sh" open --json | jq -r '.items[]|select(.unit_state=="web.service enabled").id')"
  [ "${#ID}" = 20 ]
}

@test "accept through the installed wrapper leaves unrelated findings and the original reference intact" {
  run "$REPO_ROOT/master.sh" accept "$ID" --reason deployment
  [ "$status" = 0 ]
  [ ! -s "$BASELINE_DIR/units" ]
  [ "$(wc -l < "$ALERT_STATE_FILE")" = 1 ]
  grep -q 'queue.service' "$ALERT_STATE_FILE"
  jq -e 'select(.category=="accepted")|.detail|contains("reason=deployment")' "$EVENTS_LOG"
  run baseline_diff
  [[ "$output" == *"new in units: queue.service enabled"* ]]
  [[ "$output" != *"new in units: web.service enabled"* ]]
  [[ "$output" == *"new in units_running: web.service"* ]]
  run "$REPO_ROOT/master.sh" accept "$ID" --reason verified
  [ "$status" != 0 ]
}

@test "changed status, observed removal and reappearance all require review again" {
  "$REPO_ROOT/master.sh" accept "$ID" --reason maintenance
  fixture systemctl_unit_files "queue.service enabled"
  DRY_RUN=1 run baseline_diff
  [ "$(jq length "$BASELINE_DIR/reviewed.json")" = 1 ]
  run baseline_diff
  [ "$(jq length "$BASELINE_DIR/reviewed.json")" = 0 ]
  fixture systemctl_unit_files "web.service enabled"
  run baseline_diff
  [[ "$output" == *"new in units: web.service enabled"* ]]
  fixture systemctl_unit_files "web.service disabled"
  run baseline_diff
  [[ "$output" == *"new in units: web.service disabled"* ]]
}

@test "stale decision, active pass and dry run cannot alter reviews" {
  fixture systemctl_unit_files "web.service disabled"
  run "$REPO_ROOT/master.sh" accept "$ID" --reason verified
  [ "$status" != 0 ]
  fixture systemctl_unit_files "web.service enabled"
  CERBERUS_DRY_RUN=1 run "$REPO_ROOT/master.sh" accept "$ID" --reason verified
  [ "$status" != 0 ]
  run flock "$STATE_DIR" "$REPO_ROOT/master.sh" accept "$ID" --reason verified
  [ "$status" != 0 ]
  [ ! -e "$BASELINE_DIR/reviewed.json" ]
  [ "$(wc -l < "$ALERT_STATE_FILE")" = 2 ]
}

@test "key options are part of the reviewed version, a replacement cannot inherit confirmation" {
  _write_shim ssh-keygen <<'SHIM'
#!/usr/bin/env bash
cat >/dev/null
echo '256 SHA256:1234567890123456789012345678901234567890123 private-comment (ED25519)'
SHIM
  local original='command="pid=45" ssh-ed25519 sample private-comment'
  local changed='command="pid=46" ssh-ed25519 sample private-comment'
  printf '%s\n' "$original" > "$ROOT_AUTHORIZED_KEYS"
  handle_finding "SOFT|persistence|-|new in root_authorized_keys: $original"
  alert_state_save
  local data key
  data="$("$REPO_ROOT/master.sh" open --json)"
  [[ "$data" != *"private-comment"* && "$data" != *'pid='* ]]
  key="$(jq -er '.items[]|select(.review=="local_key").id' <<< "$data")"
  printf '%s\n' "$changed" > "$ROOT_AUTHORIZED_KEYS"
  run "$REPO_ROOT/master.sh" accept "$key" --reason verified
  [ "$status" != 0 ]
  printf '%s\n' "$original" > "$ROOT_AUTHORIZED_KEYS"
  "$REPO_ROOT/master.sh" accept "$key" --reason verified
  run baseline_diff
  [[ "$output" != *"new in root_authorized_keys"* ]]
  printf '%s\n' "$changed" > "$ROOT_AUTHORIZED_KEYS"
  run baseline_diff
  [[ "$output" == *"pid=46"* ]]
  ! grep -q 'private-comment' "$BASELINE_DIR/reviewed.json"
}

@test "SSH notification button opens the corresponding card without sending the raw address" {
  NOTIFY_METHOD=telegram
  TG_CHAT=123
  TG_TOKEN=123:test
  _write_shim curl <<'SHIM'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$FIXTURE_DIR/posted"
cat >/dev/null
echo 200
SHIM
  handle_finding "SOFT|ssh_login_after_failures|-|peer=192.0.2.1 login=$NOW method=password failures=5"
  alert_state_save
  local id
  id="$("$REPO_ROOT/master.sh" open --json | jq -r '.items[]|select(.category=="ssh_login_after_failures").id')"
  grep -Fq "view:$id" "$FIXTURE_DIR/posted"
  ! grep -q '192.0.2.1' "$FIXTURE_DIR/posted"
  grep -q 'отказов 5' "$FIXTURE_DIR/posted"
}
