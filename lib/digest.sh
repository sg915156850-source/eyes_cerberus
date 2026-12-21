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

digest_host_metrics() {
  local load="unavailable" memory="unavailable" uptime="unavailable" disks
  if [ -r /proc/loadavg ]; then
    load="$(awk '{printf "%s / %s / %s", $1, $2, $3}' /proc/loadavg)"
  fi
  if [ -r /proc/meminfo ]; then
    memory="$(awk '
      /^MemTotal:/ { total = $2 }
      /^MemAvailable:/ { available = $2; found = 1 }
      END {
        if (total > 0 && found) printf "%.2f / %.2f GiB", available / 1048576, total / 1048576
        else printf "unavailable"
      }
    ' /proc/meminfo)"
  fi
  if [ -r /proc/uptime ]; then
    uptime="$(awk '{printf "%dd %02dh %02dm", $1 / 86400, ($1 % 86400) / 3600, ($1 % 3600) / 60}' /proc/uptime)"
  fi
  disks="$(LC_ALL=C df -hl -x tmpfs -x devtmpfs -x squashfs --output=fstype,avail,size,pcent,target 2>/dev/null \
    | awk 'NR > 1 {
        type = $1; free = $2; size = $3; used = $4
        for (i = 1; i <= 4; i++) sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "")
        if (type == "overlay" && $0 != "/") next
        if (++count <= 12) printf "  %s  %s / %s available (%s used)\n", substr($0, 1, 120), free, size, used
      }
      END { if (count > 12) printf "  %d more mounts\n", count - 12 }')" || disks=""
  printf 'CPU load (1/5/15 min): %s (%s CPUs)\n' "$load" "$(nproc 2>/dev/null || echo '?')"
  printf 'Memory available: %s\nUptime: %s\n' "$memory" "$uptime"
  printf 'Local disk space:\n%s\n' "${disks:-  unavailable}"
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
  digest_host_metrics
}

cmd_daily_digest() {
  local message
  case "${1:-}" in
    --preview) digest_text ;;
    --telegram-preview)
      python3 -I "$CERBERUS_ROOT/lib/telemetry.py" status "$STATE_DIR" ;;
    "")
      if [ "$NOTIFY_METHOD" = telegram ]; then
        message="$(python3 -I "$CERBERUS_ROOT/lib/telemetry.py" status "$STATE_DIR" 2>/dev/null)" \
          || message="$(digest_text)" || return 1
        notify DIGEST "$message" plain
      else
        message="$(digest_text)" || return 1
        notify DIGEST "$message"
      fi ;;
    *) err "usage: cerberus.sh daily-digest [--preview|--telegram-preview]"; return 2 ;;
  esac
}
