# Eyes Cerberus

**Host defense daemon for a single Linux server.** One supervised process that
watches for the malware family seen on this box in the March–April 2026 incident
(a compromised app spawning a UPX-packed ELF backdoor at `/let` that beaconed to
`nc <c2> 9009`), plus a set of lower-confidence heuristics — and responds in
tiers: high-confidence signatures are auto-contained, heuristics only alert.

> **Not** an antivirus, not an EDR, not a replacement for hardening. It is a
> narrow, auditable safety net with a bias against touching legitimate processes.

## Status

- **v2.1.2** — fixes from the first install on a second host: `cerberus
  status` reporting a running daemon's unit as not installed, a `.deb` upgrade
  leaving the daemon disabled, CPU checks missing processes with a space in
  their name. Also ships `cerberus.sh ssh` (opt-in, does nothing until run):
  take sshd off port 22 and root off passwords, with every step rolling back by
  itself unless confirmed from a new key session. First part of phase 12 in
  `ROADMAP.md` (the perimeter).
- **v2.1** — installable on any host (`install.sh` or a `.deb`), 210 tests in
  CI across Debian 12, Ubuntu 24.04 and AlmaLinux 9, and detectors that are not
  tied to one machine's incident. See `CHANGELOG.md` and `ROADMAP.md`.
- **v2.0** — the rewrite into a single supervised daemon. The v1 layout had
  been dead for weeks: a `Type=oneshot` unit whose `nohup` workers nothing
  restarted, detect loops that aborted on the first empty `grep`, and a CPU
  heuristic that SIGKILLed `unattended-upgrade` / `fwupd` / `pg_dump`.
- Known indicators for this host are tracked in `KNOWN_THREATS.md`; the
  machine-readable form is `etc/signatures/`, and `update-sigs` keeps a bundle
  current on hosts that never met this particular dropper.
- The daemon is **enabled via systemd** once you run the Install steps below.
  Until then nothing is watching — `./master.sh status` tells you which.

---

## Architecture

```
                        systemd (Restart=always)
                                  │
                          cerberus.sh run
                                  │
                 ┌────────────────┴───────────────┐
                 │   sensor loop, every 30s        │
                 │                                 │
   lib/detect.sh │  run_all_detectors ──► findings │  SEVERITY|CATEGORY|PID|DETAIL
                 │        │                        │
   lib/respond.sh│        ▼                        │
                 │  handle_finding                 │
                 │   ├─ lib/forensics.sh  (always) │──► state/evidence/
                 │   ├─ emit_event + notify()      │──► state/events.jsonl
                 │   └─ HARD only, if AUTO_RESPONSE:│
                 │        kill ─ quarantine ─ iptables
                 └─────────────────────────────────┘
                                  │
         lib/baseline.sh  ── persistence snapshot/diff ──► state/baseline/
```

### Repository layout

```
cerberus.sh              daemon: run | scan | dryscan | baseline | quarantine |
                         restore | update-sigs | report | notify-failure
master.sh                control wrapper over systemd + events log
install.sh uninstall.sh  system install/removal (see Install)
Makefile                 lint | test | check | install | deb
packaging/build-deb.sh   .deb builder (needs only dpkg-deb)
lib/
  common.sh              config load, log(), notify(), run_action() (dry-run-aware), signature helpers
  detect.sh              all detectors -> SEVERITY|CATEGORY|PID|DETAIL lines
  respond.sh             tiered responder; idempotent C2 firewall; quarantine + restore
  sigupdate.sh           verified signature bundle fetch (update-sigs)
  report.sh              period report as self-contained HTML or JSON
  forensics.sh           non-destructive evidence capture (per-PID / per-file)
  baseline.sh            persistence-surface snapshot + diff
etc/
  cerberus.env.example   copy to cerberus.env and edit (cerberus.env is git-ignored)
  whitelist.txt          process names exempt from the high_cpu heuristic
  signatures/            malware_md5, malware_sha256, malware_paths, c2_ips,
                         c2_ports, miner_patterns, revshell_patterns,
                         loader_patterns
systemd/                 eyes-cerberus.service + eyes-cerberus-failure.service
ir/                      MANUAL incident-response tools (not run by the daemon)
  quick_response.sh  emergency_remediation.sh  docker/
  experimental/          unsupported, excluded from packages -- see its README
tests/                   bats suite + PATH shims (see "Verifying a change")
.github/workflows/ci.yml lint, tests on 3 distros, package + install smoke tests
state/                   runtime (git-ignored): events.jsonl, evidence/, quarantine/, baseline/
```

---

## Detections

### HARD — auto-contained when `AUTO_RESPONSE=1`

| Category | Trigger | Response |
|---|---|---|
| `malware_path` | file at a path in `signatures/malware_paths.txt`, perms ≠ `000` | quarantine copy, `chmod 000` original (not deleted), kill anything executing it |
| `malware_hash` | file under `/tmp /var/tmp /dev/shm` or `/root/*/.next/standalone` matching `signatures/malware_md5.txt` or `signatures/malware_sha256.txt` | quarantine + `chmod 000` |
| `malware_proc` | a process whose exe is in a volatile dir **and** matches a known hash | kill + quarantine the binary |
| `c2_beacon` | `nc`/`ncat`/`socat` argv contains a known C2 IP or suspicious port | re-apply C2 firewall + kill |
| `c2_socket` | an established outbound socket to a known C2 IP (any client) | re-apply C2 firewall + kill |
| `miner` | argv matches `signatures/miner_patterns.txt` **and** instantaneous CPU over threshold | kill + quarantine the binary |

### SOFT — evidence + alert only, process/file untouched

| Category | Trigger |
|---|---|
| `high_cpu` | non-whitelisted process over `CPU_THRESHOLD` on `CPU_SUSTAIN_SAMPLES` consecutive passes (instantaneous CPU, not `ps` average) |
| `revshell` | argv shaped like a reverse shell — `/dev/tcp` redirect, `nc -e`, `socat ... exec:`, the python/perl/php one-liners (`signatures/revshell_patterns.txt`). Argv heuristics: an administrator debugging with `socat` looks the same from outside, which is why this never escalates to HARD |
| `fileless` | a process executing from anonymous memory (`/memfd:…`) — a payload that never touched the disk |
| `loader` | a cron entry or unit `ExecStart` that downloads code and runs it (`curl\|sh`, `base64 -d\|sh`, fetch-chmod-run) — reported once per distinct line, not only when new |
| `miner` | miner-like argv but **not** CPU-hot |
| `exe_in_volatile` / `deleted_exe` | process running from `/tmp`,`/dev/shm`,… or from an unlinked binary whose origin was a volatile dir (package upgrades under `/usr` are ignored) |
| `new_listener` | a listening TCP port absent from `state/baseline/listeners` |
| `persistence` | additions vs `state/baseline/` in: root crontab, `/etc/cron.*`, systemd unit files, running services, `/root/.ssh/authorized_keys`, root shell rc files, `/etc/ld.so.preload`, accounts in `/etc/passwd`, `sudoers` + `sudoers.d`, effective `sshd_config`, `/etc/pam.d`, and setuid/setgid files under `SETUID_DIRS` (checked once every `PERSISTENCE_EVERY` passes; removals are ignored) |
| `upx_new` | a newly-appeared UPX-packed executable in a world-writable dir |

Out of scope by design: the persistence/dotfile checks above only cover the
specific paths listed (crontab, `cron.*`, systemd units, `authorized_keys`,
shell rc files, `ld.so.preload`, etc.) — the daemon does not scan arbitrary
top-level dotfiles or directories under `/root`.

There is no general outbound-connection (egress) watch: outbound traffic is
checked only against the known C2 addresses (`c2_socket`). Earlier versions of
this README listed an `egress` detector and a `DETECT_EGRESS` switch that were
never implemented; a leftover `DETECT_EGRESS=` line in `cerberus.env` does
nothing.

`whitelist.txt` exempts a process name from `high_cpu` only. `miner` does not
read it: a whitelisted name would be the cheapest disguise for a miner.

---

## Install

```bash
sudo ./install.sh            # install or upgrade, nothing is started
sudo ./install.sh --enable   # ... and enable + start the unit
sudo ./install.sh --dry-run  # print what it would do
```

That gives you:

| Path | Holds |
|---|---|
| `/opt/eyes-cerberus` | code |
| `/etc/eyes-cerberus` | `cerberus.env`, `whitelist.txt`, `signatures/` |
| `/var/lib/eyes-cerberus` | `events.jsonl`, `evidence/`, `quarantine/`, `baseline/` |
| `/usr/local/sbin/cerberus` | symlink to `master.sh` |

The installer is idempotent: re-running upgrades the code and never overwrites
an edited signature file, `whitelist.txt` or `cerberus.env`. Upgrading from an
older repo-local install carries `state/` across, so the first pass afterwards
does not report every existing cron job as new. `sudo ./uninstall.sh` reverses
it and keeps evidence and quarantine unless you pass `--purge`.

A Debian package is available too:

```bash
make deb                                   # -> dist/eyes-cerberus_<version>_all.deb
sudo dpkg -i dist/eyes-cerberus_*_all.deb
```

Then, before starting:

```bash
sudo $EDITOR /etc/eyes-cerberus/cerberus.env
sudo /opt/eyes-cerberus/cerberus.sh dryscan   # every detector, no action taken
sudo systemctl enable --now eyes-cerberus.service
cerberus status                               # -> daemon: active (<pid>)
```

### Running from the checkout instead

The daemon works either way and picks the layout itself: if `etc/signatures/`
sits next to the code it uses the checkout (`./etc`, `./state`) — otherwise it
uses `/etc/eyes-cerberus` and `/var/lib/eyes-cerberus`. Force it with
`CERBERUS_LAYOUT=repo|fhs`, or point `CERBERUS_CONF_DIR` / `CERBERUS_STATE_DIR`
at the directories directly (this is how the tests run, and how a second
instance on one host would).

```bash
cp etc/cerberus.env.example etc/cerberus.env
./cerberus.sh dryscan
sudo cp systemd/eyes-cerberus.service /etc/systemd/system/   # edit the paths first
```

### If the daemon dies

`eyes-cerberus.service` has `OnFailure=eyes-cerberus-failure.service`, which
sends one `daemon_down` alert through the configured `NOTIFY_METHOD`. systemd
restarts the daemon forever, so this only fires when it stops for good — which
is also the first thing an attacker with root arranges. A host that has gone
quiet is not the same as a host that is clean.

Optional daily digest (writes nothing external, just to the journal):

```cron
0 9 * * *  /opt/eyes-cerberus/master.sh digest 1 | systemd-cat -t cerberus-digest
```

iptables rules are re-applied by the daemon on every start. If you also want them
to survive a reboot before the daemon comes up, install `netfilter-persistent`
and `netfilter-persistent save` — that step is left to you.

---

## Operating it

```bash
./master.sh status         # daemon + firewall + dropper-paths + recent events
./master.sh scan           # one detect+respond pass right now
./master.sh dryscan        # one pass, print findings, take NO action
./master.sh digest 7       # summarise events.jsonl for the last 7 days
./master.sh logs 200       # journalctl -u eyes-cerberus
./master.sh baseline       # rebuild the persistence baseline — do this ONLY after
                           # reviewing the current host state as known-good
./master.sh quarantine     # what has been contained, and when
./master.sh restore <id>   # put one of them back (prompts first)
./master.sh report 30 html > report.html   # period report, self-contained page
./master.sh report 30 json | jq .          # the same data, machine-readable
```

### Undoing a containment

Auto-response is only safe if it is reversible. Every quarantined file keeps a
`.metadata` sidecar with its original path, permissions and hashes, and
`restore` uses it to put the file back exactly as it was:

```bash
./master.sh quarantine
ID                                              TIME                        REASON              ORIGINAL
20260906_141233_let_ac65b89c...                 2026-09-06T14:12:33+00:00   HARD/malware_path   /tmp/let
./master.sh restore 20260906_141233_let_ac65b89c...
```

The quarantined copy is authoritative, not the neutralised original — the file
left on disk at `chmod 000` may have been touched since. Restoring is recorded
in `events.jsonl` like any other action.

After a legitimate change (new service, new cron job, new listening port) you
will get one `persistence` / `new_listener` alert, then run `./master.sh baseline`
to re-baseline.

Runtime lives under `state/` (git-ignored): `events.jsonl` (one JSON line per
finding), `evidence/`, `quarantine/`, `baseline/`, and `cerberus.log` — a plain
log that also carries an hourly `heartbeat: N passes, M events total` line so you
can tell the loop is alive even when nothing fires.

### Notifications and daily digest

Set `NOTIFY_METHOD=telegram` with `TG_TOKEN` and `TG_CHAT`, or
`NOTIFY_METHOD=webhook` with `WEBHOOK_URL`, in `/etc/eyes-cerberus/cerberus.env`.
The example also supports email via `EMAIL_TO`. The default `log` writes to
the local log. Configure the channel before starting the daily timer:

```bash
sudo cerberus notify-test
sudo cerberus daily-digest --preview
sudo systemctl enable --now eyes-cerberus-digest.timer
```

The test exits with an error when the channel is local-only, incomplete or
the receiver rejects the message. Restart the running daemon after editing its
configuration so detector alerts use the new channel. The standalone timer
runs at 09:00 UTC and catches up once after a missed run. The digest shows the
daemon state, a fingerprint of the installed signature files, the latest scan's
open SOFT count, and new SOFT, closed SOFT and HARD counts by category over the
last 24 hours. A SOFT finding closes when a scan observes that the forget window
has elapsed. Daily counts use the transition history recorded after the upgrade.
The message also includes Linux load averages and CPU count, available memory,
uptime, and free space on local disks.

For an on-demand digest, configure Telegram with the numeric ID of your
private chat, start the bot in Telegram, and enable the command listener:

```bash
sudo systemctl enable --now eyes-cerberus-telegram.service
```

Send `/status` from that chat. The service uses Python 3 and Telegram long
polling. Use one listener for the bot, with no Telegram webhook configured.
The command menu is registered for the configured chat.

### Reports

`report` reads `events.jsonl` plus the current state of the host and writes to
stdout. The HTML is one self-contained page — no fonts, scripts or styles
fetched from anywhere, because a report that phones out to a CDN is not
something you hand to someone else, and it would not render on the isolated
box you are most likely reading it on. It respects the viewer's light/dark
setting, and every attacker-controlled string in it is escaped.

`json` is the same data for a script to consume: totals, counts by severity
and category, and the most recent 200 events.

### Keeping signatures current

The signatures in this repository describe one host's incident. For a host
that has never met that dropper, point the daemon at a bundle:

```bash
# in cerberus.env
SIGNATURE_URL=https://example.com/cerberus/signatures.tar.gz
SIGNATURE_SHA256=https://example.com/cerberus/signatures.sha256   # or the digest itself
```

```bash
./cerberus.sh update-sigs --dry-run    # what would change
./cerberus.sh update-sigs              # verify, install, keep the old set
```

A bundle is a flat tar.gz of `*.txt` signature files and nothing else. There is
no unverified path: without a matching SHA-256 the bundle is not installed,
because that file decides what a root process kills. The previous set is kept
at `signatures.prev/` for a manual rollback, and anything you maintain by hand
goes in `<name>.txt.local` — those entries are appended after every update
rather than being overwritten.

Run it from cron if you want it current:

```cron
17 4 * * *  /opt/eyes-cerberus/cerberus.sh update-sigs
```

### Taking sshd off port 22 without locking yourself out

`cerberus.sh ssh` is the one part of Eyes Cerberus that changes how you reach
the host, so it is built around one rule: nothing is taken away until a new
session has proven that the replacement works, and an unconfirmed change undoes
itself.

```bash
# on your own computer: the private key never leaves it
ssh-keygen -t ed25519 -f ~/.ssh/myserver
scp ~/.ssh/myserver.pub root@server:/root/      # or paste it into `add-key -`

# on the server
cerberus.sh ssh add-key /root/myserver.pub
cerberus.sh ssh stage 2222      # listens on 22 AND 2222, rollback armed
# from your computer, a NEW session:  ssh -p 2222 -i ~/.ssh/myserver root@server
cerberus.sh ssh confirm         # in that session: rollback disarmed
cerberus.sh ssh lock            # 2222 only, root by key only, rollback armed
# another NEW session on 2222, and in it:
cerberus.sh ssh confirm
cerberus.sh ssh status
```

- `stage` and `lock` arm a transient systemd timer
  (`eyes-cerberus-ssh-rollback.timer`) **before** touching sshd. If nobody
  confirms within `SSH_CONFIRM_SECONDS` (15 minutes), it restores the previous
  step and records a HARD `ssh_rollback` event. No `systemd-run`, no change.
- `confirm` only works from a session that came in on the new port **and**
  logged in with a key, read from sshd's own `Accepted publickey ...` line. A
  session on the old port, or one that used a password, proves nothing.
- Changes go into `/etc/ssh/sshd_config.d/01-eyes-cerberus.conf`, named to sort
  first: sshd keeps the first value it reads, and cloud images ship
  `50-cloud-init.conf` with `PasswordAuthentication yes`. Before applying,
  `sshd -T` is asked what it will actually do; if another file still wins,
  nothing is changed.
- On Ubuntu 22.10+ the ports live in `ssh.socket`; `stage`/`lock` run
  `daemon-reload` and restart the socket. Open sessions survive
  (`KillMode=process`). Elsewhere sshd is reloaded.
- fail2ban's `sshd` jail is pointed at the new port through
  `/etc/fail2ban/jail.d/eyes-cerberus-ssh.local`.
- `lock` stops root password logins (`PermitRootLogin prohibit-password`);
  `lock --all-users` stops password logins for everyone.
- `rollback` with no flag undoes all of it. A firewall at your hosting provider
  is invisible from the host: if it blocks the new port, the new session does
  not connect, and the change rolls itself back.
- Afterwards, update `~/.ssh/config` on your side (`Port`, `IdentityFile`) and
  anything else that connects, VS Code Remote-SSH included.

### Configuration (`etc/cerberus.env`)

| Key | Default | Meaning |
|---|---|---|
| `SENSOR_INTERVAL` | `30` | seconds between passes |
| `CPU_THRESHOLD` | `85` | percent (per core) for the `high_cpu` heuristic |
| `CPU_SUSTAIN_SAMPLES` | `4` | consecutive over-threshold passes before alerting |
| `PERSISTENCE_EVERY` | `10` | run the persistence diff once every N passes (it is the slowest probe) |
| `AUTO_RESPONSE` | `1` | `0` = alert-only for everything (HARD still logs + notifies) |
| `BLOCK_C2_PORTS` | `0` | also DROP outbound to `c2_ports.txt` (affects all hosts — opt-in) |
| `DRY_RUN` | `0` | `1` = never kill/chmod/iptables, only log with `[DRY]` |
| `NOTIFY_METHOD` | `log` | `log` \| `telegram` \| `webhook` \| `email` (+ `TG_TOKEN`/`TG_CHAT`, `WEBHOOK_URL`, `EMAIL_TO`) |
| `NOTIFY_MIN_SEVERITY` | `SOFT` | `HARD` to mute SOFT notifications (still recorded in `events.jsonl`) |
| `ALERT_REPEAT_SECONDS` / `ALERT_FORGET_SECONDS` | `86400` / `3600` | a SOFT finding still open is reported once, then once per repeat window; gone longer than the forget window and back = reported at once. `0` repeat = every pass. HARD is never held back |
| `DETECT_HIGH_CPU` / `DETECT_NEW_LISTENER` / `DETECT_PERSISTENCE` / `DETECT_UPX_NEW` | `1` | toggle individual SOFT detectors |
| `DETECT_REVSHELL` / `DETECT_FILELESS` / `DETECT_SETUID` / `DETECT_LOADER` | `1` | toggle the generic detectors |
| `SETUID_DIRS` | `/tmp /var/tmp /dev/shm /home /root /opt /srv /usr/local` | where a new setuid file is worth reporting (not `/usr/bin`: that is package upgrades) |
| `UNITS_RUNNING_IGNORE` | `fwupd.service packagekit.service` | services started on demand that exit when idle; not reported as "newly running" when they wake (a new unit file still is). Empty = watch all |
| `LOG_MAX_BYTES` / `LOG_KEEP` | `10485760` / `5` | rotate `events.jsonl` and `cerberus.log` past this size, keeping N generations |
| `SIGNATURE_URL` / `SIGNATURE_SHA256` | empty | signature bundle for `update-sigs`, and the digest (inline or a URL) it must match |

Signatures are plain text, one entry per line, `#` comments — edit and the daemon
picks them up on the next pass (no restart needed).

`cerberus.env` is sourced as bash by a root process and the signature files
decide what gets killed, so write access to either is root access. The daemon
refuses to start if anything under the config directory is writable by group
or other, or is not owned by root, and re-checks on the persistence cadence
while it runs. If the permissions are loosened mid-run it does not exit —
that would leave the host unwatched — it emits a HARD `config_untrusted` event
and drops to alert-only for the rest of the run. `dryscan` warns instead of
refusing: it takes no action, and it is the command you want while fixing
exactly this.

---

## Incident-response tools (`ir/`, manual)

Not started by the daemon. Run by hand during a live incident.

- `ir/quick_response.sh {status|stop|block|evidence|quarantine|scan}` — quick actions.
- `ir/emergency_remediation.sh` — guided full response (prompts before acting).
- `ir/docker/` — Docker-based sample isolation (`CONTAINMENT_STRATEGY.md`, `containment.sh`).
- `ir/experimental/` — not supported, not packaged, not run by anything. Read
  `ir/experimental/README.md` before touching it.

---

## Verifying a change

```bash
make check                                      # lint + the whole test suite
```

`dryscan` means it: no kill, no chmod, no firewall change, and nothing that
changes what a later pass does — it will not seed the persistence baseline,
the listener baseline, the CPU sustain counter or the scan markers. (It does
append to its own run log, `state/cerberus.log`.) Seeding a baseline is a
decision — "this host is known-good" — and making it silently on a host that
may already be compromised is the wrong default.

`make lint` is `shellcheck -x -S warning` plus `bash -n` over every supported
script; `make test` is the `bats` suite under `tests/`. The tests run as an
ordinary user and never touch the host: each one gets its own
`CERBERUS_CONF_DIR` and `CERBERUS_STATE_DIR` and a `PATH` of shims for `ps`,
`ss`, `iptables`, `systemctl` and `crontab`. Where the code measures CPU from
`/proc/<pid>/stat` — which no shim can fake — the tests spawn a real idle or
spinning process and use its pid.

CI runs the same two targets on Ubuntu, then the suite again in Debian 12,
Ubuntu 24.04 and AlmaLinux 9 containers, then builds the `.deb`, installs it
into a clean Debian and checks the installed layout, and finally exercises
`install.sh` → upgrade → `uninstall.sh` on a real runner.

End-to-end against the actual host, when you want to see containment happen:

```bash
printf '#!/bin/sh\n' > /tmp/let; chmod 755 /tmp/let
./cerberus.sh dryscan                           # -> reports it, touches nothing
./cerberus.sh scan                              # -> HARD/malware_path: chmod 000 + quarantined
ls state/quarantine state/evidence; cat state/events.jsonl
sudo systemctl restart eyes-cerberus && ./master.sh status
sudo kill -9 "$(systemctl show -p MainPID --value eyes-cerberus)"
sleep 6 && systemctl is-active eyes-cerberus    # -> active (restarted)
```

---

## Disclaimer

Defensive use, on hosts you own or administer. It contains threats (kills
processes, blocks IPs) but never deletes files — originals are `chmod 000` for
forensics. It does not guarantee protection and is not a substitute for patching,
least privilege, and backups.
