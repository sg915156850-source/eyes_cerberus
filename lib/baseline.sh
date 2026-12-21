#!/usr/bin/env bash
#===============================================================================
# Eyes Cerberus - lib/baseline.sh
# Snapshot and diff the host persistence surface. Additions since the recorded
# baseline are reported as SOFT|persistence findings (alert-only). Removals are
# ignored on purpose (cleanup is not a threat signal).
# Sourced after lib/common.sh.
#===============================================================================

# Every host path this module reads is overridable so the tests can point it at
# a sandbox. On a real host these are the defaults and nothing sets them.
LD_PRELOAD_FILE="${LD_PRELOAD_FILE:-/etc/ld.so.preload}"
PASSWD_FILE="${PASSWD_FILE:-/etc/passwd}"
SUDOERS_FILE="${SUDOERS_FILE:-/etc/sudoers}"
SUDOERS_DIR="${SUDOERS_DIR:-/etc/sudoers.d}"
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
SSHD_CONFIG_DIR="${SSHD_CONFIG_DIR:-/etc/ssh/sshd_config.d}"
PAM_DIR="${PAM_DIR:-/etc/pam.d}"
ROOT_AUTHORIZED_KEYS="${ROOT_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys}"

# Where a newly-appeared setuid binary is worth knowing about. Deliberately not
# the whole filesystem: a full find(1) every cycle is too expensive, and new
# setuid files under /usr/bin come from package upgrades, which is noise. These
# are the places a fresh setuid root shell actually shows up.
SETUID_DIRS="${SETUID_DIRS:-/tmp /var/tmp /dev/shm /home /root /opt /srv /usr/local}"

# Services that D-Bus or a timer starts on demand and that exit when idle. They
# come and go from the running list on their own, so a snapshot taken while one
# was down reports it as "new" every time it wakes. They are left out of
# units_running only: a new or changed unit file still shows up under units.
UNITS_RUNNING_IGNORE="${UNITS_RUNNING_IGNORE-fwupd.service packagekit.service}"

# Every category the snapshot records, in diff order. baseline_build writes this
# list to $BASELINE_DIR/.categories, so a later version that adds a category can
# tell "never recorded" from "recorded, and it was empty".
BASELINE_CATEGORIES="crontab cron_system units units_running root_authorized_keys
  root_shell_rc ld_preload accounts sudoers sshd_config pam setuid"

# A baseline written before that list existed (v2.1.0 and older) does not say
# what it captured, and v2.1.0 created an empty file for every category it found
# missing -- then reported every line of that category as new, on every pass,
# forever. For these categories an empty reference can only have come from
# that: every host has a root account, and an installed sshd, sudo or PAM always
# has configuration. Categories that are legitimately empty (root's crontab,
# authorized_keys, ld.so.preload, setuid) are never seeded this way, because
# their first entry is exactly the finding.
_BASELINE_NEVER_EMPTY="accounts sudoers sshd_config pam"

# Sources we watch. Each becomes one file under state/baseline/.
_baseline_capture() {
  local dst="$1"
  mkdir -p "$dst"

  crontab -l 2>/dev/null | grep -vE '^\s*(#|$)' | sort > "$dst/crontab" || true

  {
    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
      [ -d "$d" ] || continue
      find "$d" -maxdepth 1 -type f -printf '%p\n' 2>/dev/null
    done
    [ -f /etc/crontab ] && grep -vE '^\s*(#|$)' /etc/crontab
  } | sort > "$dst/cron_system" || true

  systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null \
    | awk '{print $1, $2}' | sort > "$dst/units" || true

  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null \
    | awk -v ignore="$UNITS_RUNNING_IGNORE" '
        BEGIN { n = split(ignore, a, /[[:space:]]+/); for (i = 1; i <= n; i++) skip[a[i]] = 1 }
        !($1 in skip) { print $1 }' \
    | sort > "$dst/units_running" || true

  sort "$ROOT_AUTHORIZED_KEYS" 2>/dev/null > "$dst/root_authorized_keys" || true

  for f in /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -f "$f" ] && sha256sum "$f" 2>/dev/null
  done | sort > "$dst/root_shell_rc" || true

  # Accounts. The login-relevant fields only, so a password hash rotation in
  # /etc/shadow does not read as a new user, but uid 0 appearing on a second
  # account does.
  cut -d: -f1,3,4,6,7 "$PASSWD_FILE" 2>/dev/null | sort > "$dst/accounts" || true

  # sudo rules, with the file they came from -- a dropped-in file under
  # sudoers.d is the quiet way to keep root.
  {
    [ -f "$SUDOERS_FILE" ] && \
      grep -vE '^[[:space:]]*(#|$)' "$SUDOERS_FILE" 2>/dev/null | sed "s|^|$SUDOERS_FILE: |"
    if [ -d "$SUDOERS_DIR" ]; then
      for f in "$SUDOERS_DIR"/*; do
        [ -f "$f" ] || continue
        grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | sed "s|^|$f: |"
      done
    fi
  } | sort > "$dst/sudoers" || true

  # sshd: the effective directives, not a hash, so the finding names what
  # changed (PermitRootLogin yes, an added AuthorizedKeysFile, ...).
  {
    [ -f "$SSHD_CONFIG" ] && grep -vE '^[[:space:]]*(#|$)' "$SSHD_CONFIG" 2>/dev/null
    if [ -d "$SSHD_CONFIG_DIR" ]; then
      for f in "$SSHD_CONFIG_DIR"/*.conf; do
        [ -f "$f" ] || continue
        grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null
      done
    fi
  } | sed -e 's/[[:space:]][[:space:]]*/ /g' -e 's/^ //' -e 's/ $//' | sort \
    > "$dst/sshd_config" || true

  # PAM is a supported place to load an arbitrary .so at every authentication.
  if [ -d "$PAM_DIR" ]; then
    find "$PAM_DIR" -maxdepth 1 -type f -exec sha256sum {} + 2>/dev/null | sort \
      > "$dst/pam" || true
  else
    : > "$dst/pam"
  fi

  # New setuid/setgid binaries in the directories that matter.
  if [ "${DETECT_SETUID:-1}" = "1" ]; then
    # shellcheck disable=SC2086  # SETUID_DIRS is a space-separated list on purpose
    find $SETUID_DIRS -xdev \( -perm -4000 -o -perm -2000 \) -type f \
      -printf '%M %u %p\n' 2>/dev/null | sort > "$dst/setuid" || true
  else
    : > "$dst/setuid"
  fi

  # `ls -1 /etc/ld.so.preload && cat ... > file` used to print the path on
  # stdout whenever the file existed. _baseline_capture's stdout is the
  # detector's finding stream, so on a host that actually has an ld.so.preload
  # -- the case this check exists for -- that bare path was parsed as a
  # finding, with the path itself landing in the severity field.
  if [ -f "$LD_PRELOAD_FILE" ]; then
    cat "$LD_PRELOAD_FILE" 2>/dev/null > "$dst/ld_preload" || : > "$dst/ld_preload"
  else
    : > "$dst/ld_preload"
  fi
}

# Compare bind scope as well as port numbers. A port with both kinds
# of bindings is non-local. Avoid making a failed ss probe a new reference.
_listener_snapshot() {
  ss -tlnH 2>/dev/null | awk '
    $1 == "LISTEN" {
      addr=$4; port=addr
      sub(/^.*:/, "", port)
      if (port !~ /^[0-9]+$/) next
      sub(/:[0-9]+$/, "", addr)
      sub(/%.*/, "", addr)
      if (addr !~ /^127\./ && addr != "[::1]" && addr !~ /^\[::ffff:127\./) wide[port]=1
      seen[port]=1
    }
    END {for (port in seen) print port, (wide[port] ? "wide" : "local")}
  ' | sort
}

_listener_baseline() {
  local snapshot
  snapshot="$(_listener_snapshot)" || return 1
  awk 'NF {print $1}' <<< "$snapshot" > "$BASELINE_DIR/listeners"
  awk '$2=="local" {print $1}' <<< "$snapshot" > "$BASELINE_DIR/listeners_local"
}

# baseline_build : (re)create the reference snapshot. Call after a known-good
# review, or on first run.
baseline_build() {
  _baseline_capture "$BASELINE_DIR"
  _baseline_write_manifest
  # also seed the listener baseline used by detect_new_listener
  if command -v ss >/dev/null 2>&1; then
    _listener_baseline || warn "could not capture listening ports"
  fi
  info "baseline rebuilt at $BASELINE_DIR"
}

_baseline_write_manifest() {
  # shellcheck disable=SC2086  # one category per line, split on purpose
  printf '%s\n' $BASELINE_CATEGORIES > "$BASELINE_DIR/.categories"
}

# _baseline_unrecorded <name> <curdir> <recorded> : true when the baseline never
# captured this category, as opposed to captured it empty. <recorded> is the
# manifest as " a b c ", or empty for a baseline that predates the manifest.
_baseline_unrecorded() {
  local name="$1" cur="$2" recorded="$3"
  [ -f "$BASELINE_DIR/$name" ] || return 0
  if [ -n "$recorded" ]; then
    case "$recorded" in *" $name "*) return 1 ;; esac
    return 0
  fi
  case " $_BASELINE_NEVER_EMPTY " in
    *" $name "*) [ ! -s "$BASELINE_DIR/$name" ] && [ -s "$cur/$name" ] && return 0 ;;
  esac
  return 1
}

# _baseline_seed_category <name> <curdir> : take the current state of one
# category as its reference. One event says so -- these lines were not diffed
# against anything, and the operator should know that rather than assume it.
_baseline_seed_category() {
  local name="$1" cur="$2" n
  n="$(grep -c . "$cur/$name" 2>/dev/null || true)"
  if ! state_writable; then
    log DRY "would record the current ${name} (${n:-0} entries) as its baseline"
    return 1
  fi
  cp "$cur/$name" "$BASELINE_DIR/$name"
  emit_event SOFT baseline_seeded "-" \
    "no reference for ${name} yet (added after the baseline was taken): recorded the current ${n:-0} entries as the baseline, unreviewed"
  return 0
}

# baseline_accept_category <name> <why> : take the current state of one category
# as its reference, after a change this tool made itself (cerberus.sh ssh). The
# rest of the baseline is left alone: whatever else changed stays a finding.
baseline_accept_category() {
  local name="$1" why="$2" cur
  [ -f "$BASELINE_DIR/units" ] || return 0   # no baseline yet: the first pass takes one
  if ! state_writable; then
    log DRY "would accept the current ${name} into the baseline: $why"
    return 0
  fi
  cur="$(mktemp -d)" || return 1
  # the setuid walk is the slow part of a capture and not needed for this
  DETECT_SETUID=0 _baseline_capture "$cur"
  if [ -f "$cur/$name" ]; then
    cp "$cur/$name" "$BASELINE_DIR/$name"
    emit_event SOFT accepted "-" "${name} taken into the baseline: $why"
  fi
  rm -rf "$cur"
}

# baseline_diff : print SOFT|persistence findings for every line that is present
# now but absent from the baseline. No-op (and self-seeding) if no baseline yet.
baseline_diff() {
  if [ ! -f "$BASELINE_DIR/units" ]; then
    # No baseline yet: record the current persistence surface instead of
    # reporting all of it as new. Never during a dry run -- taking a baseline
    # is a decision ("this host is known-good"), and making it silently on a
    # host that may already be compromised is exactly the wrong default.
    if state_writable; then
      baseline_build
    else
      log DRY "would seed the persistence baseline at $BASELINE_DIR"
    fi
    return 0
  fi
  local cur; cur="$(mktemp -d)"
  _baseline_capture "$cur"

  # Reviewed rows are a separate layer. Filter this temporary snapshot only,
  # retiring an approval when the detector observes that the exact row is gone.
  if [ -f "$BASELINE_DIR/reviewed.json" ]; then
    local -a dry=()
    state_writable || dry+=(--dry-run)
    python3 -I -B "$CERBERUS_ROOT/lib/review.py" "$STATE_DIR" reconcile "$cur" "${dry[@]}" \
      || warn "could not apply all review decisions"
  fi

  local recorded="" seeded=0
  [ -f "$BASELINE_DIR/.categories" ] && \
    recorded=" $(tr '\n' ' ' < "$BASELINE_DIR/.categories") "

  local name
  for name in $BASELINE_CATEGORIES; do
    [ -f "$cur/$name" ] || continue
    # A category with no reference used to get an empty one, so every line of
    # it read as new on every pass. Recording it once is the only answer that
    # does not either flood the operator or silently diff against nothing.
    if _baseline_unrecorded "$name" "$cur" "$recorded"; then
      _baseline_seed_category "$name" "$cur" && seeded=1
      continue
    fi
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      grep -qxF -- "$line" "$BASELINE_DIR/$name" || \
        echo "SOFT|persistence|-|new in ${name}: ${line}"
    done < <(comm -13 <(sort "$BASELINE_DIR/$name") <(sort "$cur/$name"))
  done

  # Write the manifest once for a pre-manifest baseline, and again whenever a
  # category was seeded. Every category is now either diffed or recorded.
  if state_writable && { [ -z "$recorded" ] || [ "$seeded" = 1 ]; }; then
    _baseline_write_manifest
  fi

  rm -rf "$cur"
}

# Local-only fingerprint comparison. No key blobs, options or comments.
_key_fingerprints() {
  local file="$1"
  [ -s "$file" ] || return 0
  if ! grep -qEv '^[[:space:]]*(#|$)' "$file"; then return 0; fi
  ssh-keygen -l -E sha256 -f "$file" 2>/dev/null |
    awk '$2 ~ /^SHA256:[[:alnum:]+\/=]+$/ { print $2 }' | LC_ALL=C sort -u
}

key_review() {
  require_tool ssh-keygen || return 1
  local reference="$BASELINE_DIR/root_authorized_keys" before after fp
  if [ ! -r "$reference" ] || { [ -e "$ROOT_AUTHORIZED_KEYS" ] && [ ! -r "$ROOT_AUTHORIZED_KEYS" ]; }; then
    err "root key reference or current file unavailable"
    return 1
  fi
  before="$(_key_fingerprints "$reference")" && after="$(_key_fingerprints "$ROOT_AUTHORIZED_KEYS")" || {
    err "could not parse root key fingerprints"; return 1
  }
  printf 'Root authorized_keys · SHA256 fingerprints only. Review key options separately.\n'
  while read -r fp; do
    [ -n "$fp" ] || continue
    if grep -qxF "$fp" <<< "$before"; then
      printf 'unchanged  %s\n' "$fp"
    else
      printf 'added      %s\n' "$fp"
    fi
  done <<< "$after"
  while read -r fp; do
    [ -n "$fp" ] || continue
    if ! grep -qxF "$fp" <<< "$after"; then printf 'removed    %s\n' "$fp"; fi
  done <<< "$before"
}
