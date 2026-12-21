#!/usr/bin/env bash
#===============================================================================
# Eyes Cerberus - host defense daemon
#
#   cerberus.sh run     Supervised sensor loop (this is what systemd runs).
#   cerberus.sh scan    One detector pass, print findings, then act on them.
#   cerberus.sh dryscan One detector pass, print findings, take NO action.
#   cerberus.sh baseline Rebuild the persistence baseline from current state.
#   cerberus.sh quarantine [list|restore <id>]
#                       Review contained files, or undo a containment.
#   cerberus.sh update-sigs [--dry-run]
#                       Fetch a verified signature bundle.
#   cerberus.sh ssh {status|add-key|stage|confirm|lock|rollback}
#                       Move sshd off port 22, keys only for root, with an
#                       automatic rollback unless confirmed (lib/sshharden.sh).
#
# Design notes:
#   * No `set -e`. A detector that exits non-zero (e.g. grep with no match) must
#     never kill the loop. Risky calls are guarded via run_action() / `|| true`.
#   * Detectors (lib/detect.sh) emit  SEVERITY|CATEGORY|PID|DETAIL  lines.
#   * Responder (lib/respond.sh) is tiered: HARD may auto-act, SOFT alerts only.
#   * All config lives in etc/cerberus.env (see etc/cerberus.env.example).
#===============================================================================
set -uo pipefail

_self="${BASH_SOURCE[0]}"
_dir="$(cd -P "$(dirname "$_self")" >/dev/null 2>&1 && pwd)"

# shellcheck source=lib/common.sh
source "$_dir/lib/common.sh"
# shellcheck source=lib/forensics.sh
source "$_dir/lib/forensics.sh"
# shellcheck source=lib/baseline.sh
source "$_dir/lib/baseline.sh"
# shellcheck source=lib/detect.sh
source "$_dir/lib/detect.sh"
# shellcheck source=lib/respond.sh
source "$_dir/lib/respond.sh"
# shellcheck source=lib/sigupdate.sh
source "$_dir/lib/sigupdate.sh"
# shellcheck source=lib/report.sh
source "$_dir/lib/report.sh"
# shellcheck source=lib/digest.sh
source "$_dir/lib/digest.sh"
# shellcheck source=lib/sshharden.sh
source "$_dir/lib/sshharden.sh"

VERSION="3.1.0"

# Serialize changes to alert_state.tsv and the reviewed baseline with accept.
# The shared directory descriptor is closed at the end of each pass.
with_state_lock() {
  if command -v flock >/dev/null 2>&1; then
    {
      flock -w 30 8 || { err "state busy"; return 1; }
      "$@"
    } 8<"$STATE_DIR"
  else
    "$@"
  fi
}

one_pass() {
  local act="$1"   # act | noact
  local findings
  findings="$(run_all_detectors)"
  if [ -z "$findings" ]; then
    [ "$act" = "noact" ] && echo "(no findings)"
    # an empty pass still ages out what has gone away
    if [ "$act" = "act" ]; then alert_state_load; alert_state_save || return 1; fi
    return 0
  fi
  # What was already reported, so a finding still open from the last pass is
  # not reported again (lib/respond.sh). A dry run neither reads nor advances it.
  [ "$act" = "act" ] && alert_state_load
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [ "$act" = "noact" ]; then
      printf '%s\n' "$line"
    else
      # The private event store can contain key data and command lines.
      # Keep these details out of the system journal.
      if [ -n "${CERBERUS_PASS:-}" ]; then
        local severity category process
        IFS='|' read -r severity category process _ <<< "$line"
        printf '%s|%s|%s\n' "$severity" "$category" "$process" >&2
      else
        printf '%s\n' "$line" >&2
      fi
      handle_finding "$line"
    fi
  done <<< "$findings"
  if [ "$act" = "act" ]; then alert_state_save || return 1; fi
  return 0
}

cmd_run() {
  info "Eyes Cerberus v$VERSION starting (interval=${SENSOR_INTERVAL}s, auto_response=${AUTO_RESPONSE}, dry_run=${DRY_RUN}, notify=${NOTIFY_METHOD})"
  # A daemon running on a config anyone can rewrite is worse than no daemon:
  # the host looks defended and is not.
  check_config_perms || { err "refusing to start"; exit 1; }
  [ "$AUTO_RESPONSE" = 1 ] && apply_c2_firewall
  printf '%s\t%s\n' "$$" "$(date +%s)" > "$STATE_DIR/starting" || warn "startup marker unavailable"
  if [ ! -f "$BASELINE_DIR/units" ] && state_writable; then
    with_state_lock baseline_build || warn "could not seed baseline"
  fi
  trap 'info "Eyes Cerberus stopping"; exit 0' TERM INT
  export CERBERUS_PASS=0
  local hb_every=$(( 3600 / (SENSOR_INTERVAL > 0 ? SENSOR_INTERVAL : 30) ))
  [ "$hb_every" -lt 1 ] && hb_every=1
  local conf_every="${PERSISTENCE_EVERY:-10}"
  while true; do
    # The startup check is not enough on its own: permissions can be loosened
    # while the daemon runs. Re-checking costs a handful of stat calls. On
    # failure the daemon keeps watching and reporting but stops acting --
    # exiting would leave the host unwatched, and acting on a config someone
    # else can rewrite is how the responder gets pointed at a real service.
    if [ "$AUTO_RESPONSE" = "1" ] && [ $(( CERBERUS_PASS % conf_every )) -eq 0 ]; then
      if ! check_config_perms; then
        AUTO_RESPONSE=0
        emit_event HARD config_untrusted "-" \
          "config or signatures became writable by someone other than root -- auto-response disabled for this run"
      fi
    fi
    if with_state_lock one_pass act; then
      # Report completed daemon passes independently of detections or manual scans.
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${EPOCHSECONDS:-$(date +%s)}" "$VERSION" \
        "$SENSOR_INTERVAL" "$AUTO_RESPONSE" "$DRY_RUN" "$DETECT_SSH" > "$STATE_DIR/heartbeat.tmp" \
        && mv -f "$STATE_DIR/heartbeat.tmp" "$STATE_DIR/heartbeat" \
        && { [ ! -e "$STATE_DIR/starting" ] || rm -f "$STATE_DIR/starting"; } || warn "heartbeat unavailable"
    else
      warn "detector pass returned $?"
    fi
    rotate_logs
    CERBERUS_PASS=$(( CERBERUS_PASS + 1 ))
    if [ $(( CERBERUS_PASS % hb_every )) -eq 0 ]; then
      local ev=0; [ -f "$EVENTS_LOG" ] && ev="$(wc -l < "$EVENTS_LOG" | tr -d ' ')"
      info "heartbeat: ${CERBERUS_PASS} passes, ${ev} events total, ${_ALERT_OPEN} findings open"
    fi
    sleep "$SENSOR_INTERVAL" &
    wait $!
  done
}

# Invoked by eyes-cerberus-failure.service (OnFailure=). One notification, and
# an event in the log so a later digest shows the gap was noticed.
cmd_notify_failure() {
  local since=""
  since="$(systemctl show -p ExecMainExitTimestamp --value eyes-cerberus.service 2>/dev/null || true)"
  emit_event HARD daemon_down "-" \
    "eyes-cerberus.service entered a failed state${since:+ at $since} -- host is no longer being watched"
}

cmd_quarantine() {
  case "${1:-list}" in
    list|"")
      if ! quarantine_list; then
        echo "(quarantine is empty)"
        return 0
      fi
      ;;
    restore)
      shift
      [ $# -ge 1 ] || { err "usage: cerberus.sh quarantine restore <id>"; return 2; }
      quarantine_restore "$1"
      ;;
    *)
      err "usage: cerberus.sh quarantine [list|restore <id>]"
      return 2
      ;;
  esac
}

case "${1:-run}" in
  run)      cmd_run ;;
  scan)     check_config_perms || { err "refusing to act on an untrusted config"; exit 1; }
            info "manual scan"; with_state_lock one_pass act ;;
  # dryscan takes no action, so a bad config cannot be turned against the host
  # here -- say so and carry on, since this is the command you reach for while
  # fixing exactly that kind of problem.
  dryscan)  check_config_perms || warn "continuing anyway: dryscan changes nothing"
            CERBERUS_DRY_RUN=1 DRY_RUN=1 one_pass noact ;;
  baseline) with_state_lock baseline_build ;;
  open|accept)
    require_tool python3 || exit 1
    if [ "$1" = accept ]; then check_config_perms || exit 1; fi
    DRY_RUN="$DRY_RUN" ROOT_AUTHORIZED_KEYS="$ROOT_AUTHORIZED_KEYS" \
      exec python3 -I -B "$_dir/lib/review.py" "$STATE_DIR" "$@" ;;
  keys) key_review ;;
  notify-failure) cmd_notify_failure ;;
  notify-test)
    if [ "$NOTIFY_METHOD" = log ]; then
      warn "NOTIFY_METHOD=log: external notifications are disabled; configure telegram, webhook or email"
      exit 1
    fi
    notify TEST "Test notification from $(hostname 2>/dev/null || echo unknown)" \
      && printf 'Test notification accepted by %s.\n' "$NOTIFY_METHOD"
    ;;
  triage|sources|doctor)
    require_tool python3 || exit 1
    exec python3 -I -B "$_dir/lib/telemetry.py" "$1" "$STATE_DIR" "${@:2}" ;;
  daily-digest) shift; cmd_daily_digest "$@" ;;
  telegram-poll)
    [ "$NOTIFY_METHOD" = telegram ] || exit 0
    check_config_perms || exit 1
    if ! [[ "$TG_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ && "$TG_CHAT" =~ ^[1-9][0-9]*$ ]]; then
      err "telegram-poll requires a bot token and a private Telegram chat ID"
      exit 1
    fi
    require_tool python3 || exit 1
    TG_ALLOW_ACCEPT="$TG_ALLOW_ACCEPT" TG_AI_MODEL="$TG_AI_MODEL" DRY_RUN="$DRY_RUN" \
    TG_TOKEN="$TG_TOKEN" TG_CHAT="$TG_CHAT" CERBERUS_CONF_DIR="$ETC_DIR" CERBERUS_STATE_DIR="$STATE_DIR" \
      exec python3 -I -u "$_dir/lib/telegram_poll.py" "$STATE_DIR"
    ;;
  quarantine) shift; cmd_quarantine "$@" ;;
  update-sigs) shift; sig_update "$@" ;;
  report) shift; report "${1:-7}" "${2:-html}" ;;
  ssh) shift; cmd_ssh "$@" ;;
  version|-v|--version) echo "eyes-cerberus $VERSION" ;;
  *)
    cat <<EOF
Eyes Cerberus v$VERSION
Usage: $0 {run|scan|dryscan|baseline|version}
  run       supervised sensor loop (systemd entrypoint)
  scan      one pass: detect + respond
  dryscan   one pass: detect + print only, no action
  baseline  rebuild persistence baseline from current host state
  notify-test    send a test message through the configured notification channel
  keys   compare root SSH key fingerprints against the reference
  open [ID] [--json]   inspect open findings and nearby SSH/key observations
  accept ID --reason deployment|maintenance|verified   review one unit state or key entry
  triage [--json]   prioritised open changes and recent HARD findings
  sources [--json]  SSH peers seen in the last observation window
  doctor [--wait SECONDS] [--json]   monitor health, freshness and response mode
  daily-digest [--preview|--telegram-preview]
            send the daily summary or print it locally
  telegram-poll  answer questions in the configured private Telegram chat
  notify-failure  emit a "daemon is down" alert (used by OnFailure=)
  quarantine [list|restore <id>]
            review what was contained, or put a file back
  update-sigs [--dry-run]
            fetch and verify a signature bundle (SIGNATURE_URL/SIGNATURE_SHA256)
  report [days] [html|json]
            period report over events.jsonl, on stdout
  ssh status | add-key <file.pub|-> | stage <port> | confirm | lock [--all-users] | rollback
            take sshd off port 22 and root off passwords; every step rolls
            back by itself unless confirmed from a new key session
EOF
    exit 1 ;;
esac
