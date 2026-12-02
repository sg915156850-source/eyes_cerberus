#!/usr/bin/env bash
# Daily text digest. Alert transitions contain timestamps and categories only.

digest_alerts() {
  local now="${EPOCHSECONDS:-$(date +%s)}" file
  local -a history=()
  for file in "$ALERT_HISTORY" "$ALERT_HISTORY".[0-9]*; do
    [ -f "$file" ] && history+=("$file")
  done

  awk -F '\t' -v since="$(( now - 86400 ))" -v now="$now" '
    $1 ~ /^[0-9]+$/ && $1 >= since && $1 <= now &&
      $2 ~ /^(opened|closed|hard)$/ && $3 ~ /^[a-z0-9_]+$/ {
      counts[$2, $3]++
      totals[$2]++
    }
    function summary(kind, label,   key, fields, separator) {
      printf "%s: %d", label, totals[kind]
      separator = " ("
      for (key in counts) {
        split(key, fields, SUBSEP)
        if (fields[1] == kind) {
          printf "%s%s: %d", separator, fields[2], counts[key]
          separator = ", "
        }
      }
      if (separator == ", ") printf ")"
      print ""
    }
    END {
      summary("opened", "New SOFT")
      summary("closed", "Closed SOFT")
      summary("hard", "HARD events")
    }
  ' "${history[@]}" </dev/null
}

digest_text() {
  local daemon host fingerprints open=0 stats
  local -a signatures=()
  local file

  daemon="$(systemctl is-active eyes-cerberus.service 2>/dev/null)" || true
  host="$(hostname 2>/dev/null || echo unknown)"
  if [ -f "$ALERT_STATE_FILE" ]; then
    open="$(awk -F '\t' 'NF >= 4 && $2 ~ /^[0-9]+$/ { n++ } END { print n+0 }' "$ALERT_STATE_FILE")" || return 1
  fi
  stats="$(digest_alerts)" || return 1

  for file in "$SIG_DIR"/*.txt; do
    [ -f "$file" ] && signatures+=("${file##*/}")
  done
  fingerprints="none"
  if [ "${#signatures[@]}" -gt 0 ]; then
    fingerprints="$(cd "$SIG_DIR" && LC_ALL=C sha256sum -- "${signatures[@]}" \
      | LC_ALL=C sort | sha256sum)" || return 1
    fingerprints="${fingerprints:0:12}"
  fi

  printf '%s\n' "Daily digest for $host (last 24 hours)" \
    "Daemon: ${daemon:-unknown}" \
    "Signatures: $fingerprints" \
    "Open SOFT (last scan): $open" \
    "$stats"
}

cmd_daily_digest() {
  local message
  case "${1:-}" in
    --preview) digest_text ;;
    "") message="$(digest_text)" || return 1
        notify DIGEST "$message" ;;
    *) err "usage: cerberus.sh daily-digest [--preview]"; return 2 ;;
  esac
}
