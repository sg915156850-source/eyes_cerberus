# Operating Eyes Cerberus 3

## Paths and trust

| Location | Purpose |
|---|---|
| `/opt/eyes-cerberus` | Installed code |
| `/usr/local/sbin/cerberus` | Control wrapper |
| `/etc/eyes-cerberus` | Executable shell config, signatures, CPU whitelist, optional service aliases |
| `/var/lib/eyes-cerberus` | Baseline, event and transition logs, SSH window, evidence and quarantine |

A checkout uses its own `etc/` and `state/`. Avoid mixing the checkout with an installed deployment. Set `CERBERUS_CONF_DIR` and `CERBERUS_STATE_DIR` explicitly when using a custom layout. The MCP process defaults to the installed layout. It never sources the shell config.

The root daemon sources `cerberus.env` as Bash. Keep its file and directory root-owned and free of group or world write access. Keep the executable tree and any MCP Python environment equally trusted. The service uses a restricted capability set and needs access to host processes, temporary directories and network state. Review the [systemd unit](../systemd/eyes-cerberus.service) before deployment.

## Before and after a change

1. Save a private copy of the running code, settings, signature files and baseline. Keep raw evidence out of issue trackers, general chat and version control.
2. Run `sudo cerberus dryscan` and review any matches. Use `sudo cerberus keys` to compare root key fingerprints. Key restrictions and options require separate inspection.
3. Restart the affected Cerberus units after a config or code change. Verify `sudo cerberus doctor --json`, `sudo cerberus triage --json` and `sudo cerberus daily-digest --preview`. A monitoring gap deserves investigation even on a quiet server.
4. Only after reviewing **all** current drift, use `sudo cerberus baseline` if you intend to replace the reference. It accepts all current differences, including unrelated changes to logins, services and ports. An old open item may remain until its grace period expires.

For a script upgrade rollback, stop the Cerberus daemon and optional bot, restore your previous code and unit files, reload systemd if units changed, then start the services that were running. Preserve the current journals and evidence. When using packages, reinstall the previously reviewed package and check service enablement. Automatic firewall rules and previous quarantine decisions persist independently of an upgrade.

## Interpreting the views

- **Timing.** The default interval is 30 seconds after each pass. The heartbeat is updated after a completed daemon pass, independently of manual scans and findings. An age over the larger of 180 seconds or three configured intervals is stale. An individual probe can still fail.
- **Open observations.** The default SOFT reminder is 86400 seconds. The expiration grace is 3600 seconds, with a lower bound of three persistence cycles. Expiration means the detector stopped reporting the condition. It does not confirm remediation. The summary reads up to 2 MiB of current state and 2 MiB per transition file, including up to five rotations. Check `state_status` and `history_status`. Missing retained history limits completeness.
- **Rank.** `urgent` includes SSH login correlations and process heuristics worth fast inspection. `review` includes access changes and non-loopback binds. `watch` groups routine service changes, local binds and repeated failures. Priority expresses review order. It is separate from the HARD/SOFT response policy. Triage groups observations by category, surface, port or peer. The CLI shows up to 20 groups. Telegram shows up to 10.
- **Recent events.** MCP and Telegram read the last 1 MiB of the current event file and the previous rotation. Triage shows at most five HARD events in that sample from the last 24 hours. Consult transition totals and the local record for the full context. A missing event in this view does not establish that it never happened.
- **SSH.** Every other pass, local journal records from the current boot are filtered to familiar root OpenSSH executable paths. Parsing covers password, public key and keyboard-interactive authentication. Missing metadata, custom builds, forwarded logs or disabled journaling may leave gaps. An empty window only indicates no matching records were read. The window spans 900 seconds, with at most 4096 records and 20 ranked peers. A capped window may omit earlier attempts. The five latest SSH signals in the 24-hour event sample can outlast the window.
- **Attribution.** Failures from invalid users count toward a burst. Only failures for the same valid account and peer preceding an accepted login count toward a correlation. Success resets the counter for that pair. The default threshold is five. A peer can represent multiple users. A matching C2 socket identifies contact and does not establish who initiated it. No external lookup is made.
- **Privacy.** SSH windows store addresses locally. Account names are used only during correlation. The MCP output uses the first 12 hexadecimal characters of SHA-256 over the canonical IP as a reference. It can be matched against candidate addresses. The `/sources` Telegram command deliberately reveals raw IPs to the configured owner. See below for the fields in interactive review cards.

## Individual review in 3.1

- `doctor --wait 60` waits up to 60 seconds for the daemon's first completed pass. Accepted bounds are 0–300. The live startup marker is displayed as pending for at most 120 seconds. Check `phase`, `issues` and exit status. Starting and degraded states exit with 1. A working scanner can still lack SSH coverage.
- `open [ID] [--json]` lists individual SOFT observations. Use `--offset 20` for the next CLI page. The ID covers category, recorded detail and first observation time. For a correlated SSH login the detail view includes up to five nearby root key observations. The delay is measured from the recorded login to first observation of a new line. A new line can also reflect an edit to options or a comment. A scan does not establish insertion time, authorship or causal linkage.
- `accept ID --reason verified` records an independently checked, expected change. Reasons are `deployment`, `maintenance` and `verified`. Never automate acceptance. This command checks the live row under a lock shared with scans, requires a fresh heartbeat, rejects incomplete observation state, dry runs and findings last seen more than one hour ago. If busy, retry after the pass. It requires Python 3.9+ and `flock` from util-linux.
- Supported decisions cover one `units` row (service name and enablement status), one `units_running` row (name and running state), or one printable ASCII `root_authorized_keys` line up to 8192 bytes parseable by `ssh-keygen`. The command does not verify unit file contents, change service settings or authorize a login. Examine the actual unit and check key options separately. The local detail view includes a SHA-256 digest of the entire key line excluding the newline. An option change can leave the public key fingerprint unchanged. Other observations are inspection-only.
- Active decisions in `baseline/reviewed.json` contain the surface and digest of each exact row. File contents stay separate from the original baseline. The next persistence snapshot that lacks the row retires its decision. A disappearance entirely between two snapshots is invisible. Missing data during collection may result in another review. The event log contains `review_requested` and `accepted` with ID, actor, reason, time and version digest. Verify `accepted` when auditing. Older agents ignore the decision file and may report changes again. Keep it with your private state backups.

## Telegram review and optional AI

Use the private owner chat with the polling service. An SSH alert opens a detail card. Use `/open` to refresh an expired button. Replies can include simple service names, UTC times and observation IDs. Key material and key fingerprints stay off this channel. Viewing observations needs no model.

- `TG_ALLOW_ACCEPT=0` is the default. With explicit opt-in (`1`), only the configured private owner can approve one unit state. A confirmation expires after 60 seconds, on cancellation or when consumed. The bot checks the live state on confirmation. Anyone controlling that Telegram account can use this feature. Leave it disabled if this risk is unacceptable. MCP always remains read-only.
- With `TG_AI_MODEL` empty, the assistant button returns a prompt for the owner to paste into Codex. For direct replies, the operator may select a compatible [Responses API](https://developers.openai.com/api/docs/guides/text) model and provision a separate private `/etc/eyes-cerberus/openai.key` file readable only by the listener account (normally root). Restart the Telegram listener after settings changes. No credentials are supplied or created by the installer. Never commit this file.
- A confirmed request can incur API charges. The bot sends OpenAI the observation category, surface, priority, UTC times, SSH method and failure count when applicable, nearby time differences and coverage statuses. The request excludes raw logs, IPs, service and account names, IDs, key data and commands. The bot uses `store=false`, no tools, at most 900 output tokens and a one-minute cooldown per listener process. Responses are sent to the owner via Telegram. Provider data policies still apply. Verify the explanation independently. It cannot authorize an action.

## Local review and recovery

```bash
sudo cerberus status
sudo cerberus logs 50
sudo cerberus quarantine
sudo cerberus report 7 html
sudo cerberus report 7 json
```

The raw status, digest and report can contain sensitive strings supplied by untrusted processes. Keep exports private. Reports use the current event log. With jq they filter by period and list up to 200 events. Without jq the fallback totals cover the current file regardless of period.

After independently verifying a false positive, run `sudo cerberus restore ID` with the exact ID from the quarantine list. Inspect the original destination first. The command prompts before writing the saved copy back to its original path and resetting its mode. It can replace an existing file. Permission changes are containment measures, not isolation from root.

`sudo ./uninstall.sh` removes the script installation and keeps state and configuration. Purge deletes evidence and quarantine. Firewall rules are separate and remain in effect. Optional MCP environments and client registrations are managed independently.

## Services and delivery

The service alias `cerberus` is built in. Create an optional trusted `/etc/eyes-cerberus/services.tsv` with one tab-separated alias, display name and exact systemd unit per line. Up to three additional single-word chat aliases per service are allowed. The reader accepts up to 16 lines within 4096 characters.

```text
web	Web	nginx.service
```

Restart the bot and reconnect the MCP client after edits. The MCP input schema allows only these aliases. No wildcard unit queries or service operations are available.

For an outbound webhook set `NOTIFY_METHOD=webhook` and `WEBHOOK_URL` to a trusted HTTPS receiver. For email use `NOTIFY_METHOD=email`, `EMAIL_TO` and a configured local mailer. Webhook and email alerts include category, severity and time. Digests can also include hostname, mount points and capacity. Confirm delivery with `sudo cerberus notify-test` and check the receiver. The Telegram preview command is local and sends nothing.

If the daemon enters a failed state, the failure unit attempts a notification. Host power loss or a network outage can prevent delivery. Use an external availability monitor if you need to detect such outages.

## Signature bundles

Maintain reviewed plain-text indicators under `/etc/eyes-cerberus/signatures`. The daemon reloads local indicators on subsequent passes. To update from a bundle, set `SIGNATURE_URL` to a trusted HTTPS tarball of flat text files and pin `SIGNATURE_SHA256` to an independently verified digest. Check the preview before applying.

```bash
sudo cerberus update-sigs --dry-run
sudo cerberus update-sigs
```

The previous set is kept at `signatures.prev/` until the next update. Keep local additions in files such as `c2_ips.txt.local` for merging after updates. Review firewall state independently after changing network indicators.

## Optional SSH administration

The passive detector never changes SSH configuration. The following administrative workflow is independent of monitoring and can change access. Use an out-of-band recovery console and verify your provider's network policy first.

### Taking sshd off port 22 without locking yourself out

`cerberus ssh` is the one part of Eyes Cerberus that changes how you reach
the host, so it is built around one rule: nothing is taken away until a new
session has proven that the replacement works, and an unconfirmed change undoes
itself.

```bash
# on your own computer: the private key never leaves it
ssh-keygen -t ed25519 -f ~/.ssh/myserver
scp ~/.ssh/myserver.pub root@server:/root/      # or paste it into `add-key -`

# on the server
cerberus ssh add-key /root/myserver.pub
cerberus ssh stage 2222      # listens on 22 AND 2222, rollback armed
# from your computer, a NEW session:  ssh -p 2222 -i ~/.ssh/myserver root@server
cerberus ssh confirm         # in that session: rollback disarmed
cerberus ssh lock            # 2222 only, root by key only, rollback armed
# another NEW session on 2222, and in it:
cerberus ssh confirm
cerberus ssh status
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
