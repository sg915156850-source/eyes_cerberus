#!/usr/bin/env bats

setup() {
  load helper
  cerberus_setup
  cerberus_load
}

@test "observation mode is the default for fresh installations" {
  [ "$AUTO_RESPONSE" = 0 ]
  grep -qx 'AUTO_RESPONSE=0' "$REPO_ROOT/etc/cerberus.env.example"
}

@test "root config trust check runs before sourcing" {
  printf 'touch "%s"\n' "$TEST_TMP/marker" > "$CONFIG_FILE"
  chmod 666 "$CONFIG_FILE"
  run "$REPO_ROOT/cerberus.sh" version
  [ "$status" -ne 0 ]
  [ ! -e "$TEST_TMP/marker" ]
}

@test "an established socket must have the exact C2 peer, not the local or a similar address" {
  sig c2_ips.txt 203.0.113.9
  fixture ss_established \
    '0 0 203.0.113.9:5000 192.0.2.1:42' \
    '0 0 192.0.2.1:5000 203.0.113.90:80'
  run detect_c2
  [ -z "$output" ]
  fixture ss_established '0 0 192.0.2.1:5000 [::ffff:203.0.113.9]:80'
  run detect_c2
  [[ "$output" == "HARD|c2_socket|-|"* ]]
}

@test "a wider bind on a known loopback-only port is a separate alert" {
  fixture ss_listen 'LISTEN 0 20 127.0.0.1:8080 *:*' 'LISTEN 0 20 [::1]:8080 *:*'
  detect_new_listener
  fixture ss_listen 'LISTEN 0 20 127.0.0.1:8080 *:*' 'LISTEN 0 20 [::]:8080 *:*'
  run detect_new_listener
  [[ "$output" == "SOFT|listener_expanded|-|new LISTEN port 8080 scope widened" ]]
}

@test "a v2 port reference survives a dry run and upgrade" {
  echo 443 > "$BASELINE_DIR/listeners"
  fixture ss_listen 'LISTEN 0 20 127.0.0.1:8080 *:*'
  DRY_RUN=1 run detect_new_listener
  [ ! -f "$BASELINE_DIR/listeners_local" ]
  run detect_new_listener
  [[ "$output" == *"SOFT|new_listener|-|new LISTEN port 8080"* ]]
  [ "$(cat "$BASELINE_DIR/listeners")" = 443 ]
  [ "$(cat "$BASELINE_DIR/listeners_local")" = 8080 ]
}

@test "an SSH window with more failures does not open a second burst" {
  alert_state_load
  handle_finding "SOFT|ssh_burst|-|peer=192.0.2.1 failures=5"
  handle_finding "SOFT|ssh_burst|-|peer=192.0.2.1 failures=9"
  handle_finding "SOFT|ssh_login_after_failures|-|peer=192.0.2.1 login=999 method=password failures=8"
  alert_state_save
  [ "$(wc -l < "$EVENTS_LOG")" = 2 ]
  [ "$(wc -l < "$ALERT_STATE_FILE")" = 2 ]
}

@test "passive SSH probe honors disable, cadence and dry run" {
  _write_shim journalctl <<'SHIM'
#!/usr/bin/env bash
echo called >> "$FIXTURE_DIR/journalctl.calls"
exit 0
SHIM
  DETECT_SSH=0 detect_ssh_activity
  CERBERUS_PASS=1 detect_ssh_activity
  [ -z "$(calls journalctl)" ]
  DRY_RUN=1 detect_ssh_activity
  [ "$(calls journalctl)" = called ]
  [ ! -e "$STATE_DIR/ssh_window.json" ]
  detect_ssh_activity
  jq -e '.status == "ok" and .sources == 0' "$STATE_DIR/ssh_window.json"
}

@test "triage, sources and doctor work through the wrapper and exclude raw details" {
  alert_state_load
  handle_finding 'SOFT|persistence|-|new in sudoers: private-proof'
  alert_state_save
  run "$REPO_ROOT/master.sh" triage --json
  [ "$status" -eq 0 ]
  [[ "$output" != *"private-proof"* ]]
  jq -e '.groups[0].surface == "sudoers"' <<< "$output"
  run "$REPO_ROOT/master.sh" sources --json
  jq -e '.status == "unavailable"' <<< "$output"
  run "$REPO_ROOT/master.sh" doctor --json
  [ "$status" -eq 1 ]
  jq -e '.monitor.heartbeat == "unavailable"' <<< "$output"
}

@test "key review prints only fingerprints, preserving the reference" {
  : > "$BASELINE_DIR/root_authorized_keys"
  ROOT_AUTHORIZED_KEYS="$TEST_TMP/authorized_keys"
  echo 'placeholder' > "$ROOT_AUTHORIZED_KEYS"
  _write_shim ssh-keygen <<'SHIM'
#!/usr/bin/env bash
echo '256 SHA256:abc123 private-comment (ED25519)'
SHIM
  run key_review
  [[ "$output" == *"added      SHA256:abc123"* && "$output" != *private-comment* ]]
  [ ! -s "$BASELINE_DIR/root_authorized_keys" ]
}

@test "quarantine handles a space in a path and refuses a linked original" {
  local file="$TEST_TMP/name with space"
  echo hello > "$file"
  chmod 700 "$file"
  ln -s "$file" "$TEST_TMP/link"
  AUTO_RESPONSE=1 handle_finding "HARD|malware_path|-|$TEST_TMP/link perms=700"
  [ "$(stat -c %a "$file")" = 700 ]
  AUTO_RESPONSE=1 handle_finding "HARD|malware_path|-|$file perms=700"
  [ "$(stat -c %a "$file")" = 0 ]
  run quarantine_list
  [[ "$output" == *"name with space"* ]]
}

@test "an unconfirmed file digest is not acted on" {
  echo sample > "$TEST_TMP/file"
  chmod 700 "$TEST_TMP/file"
  AUTO_RESPONSE=1 handle_finding "HARD|malware_hash|-|$TEST_TMP/file md5=outdated"
  [ "$(stat -c %a "$TEST_TMP/file")" = 700 ]
}

@test "miner and socket observations cannot stop a service or copy its executable" {
  _kill_pid() { touch "$TEST_TMP/kill"; }
  _quarantine_file() { touch "$TEST_TMP/quarantine"; }
  snapshot_pid() { :; }
  AUTO_RESPONSE=1 handle_finding "HARD|miner|$$|test"
  AUTO_RESPONSE=1 handle_finding "HARD|c2_socket|$$|test"
  [ ! -e "$TEST_TMP/kill" ] && [ ! -e "$TEST_TMP/quarantine" ]
}
