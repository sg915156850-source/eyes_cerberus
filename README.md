# Eyes Cerberus 3.1 · preview

The published package and downloadable demo below are **3.0.0**. Features marked 3.1 require this source checkout.

**See what changed on a Linux server, which SSH connections deserve a closer look, and whether monitoring is still working.**

[Download v3.0.0](https://github.com/sg915156850-source/eyes_cerberus/releases/tag/v3.0.0) · [По-русски](README.ru.md) · [Changes in v3](CHANGELOG.md) · [Security policy](SECURITY.md) · [MIT license](LICENSE)

Eyes Cerberus runs on one host under systemd. It checks processes, files, sockets and persistence settings against local rules and a baseline. Start with a terminal. Add a private Telegram bot for alerts or connect Codex over a local, read-only MCP interface. The scanner runs independently of both.

## Review one change in 3.1

In a 3.1 checkout, try the [interactive offline example](examples/review_demo.py) on Linux with Python 3.9+. Open the generated file in a browser. The example runs the SSH parser and review queue on synthetic records. Approvals in this page stay inside the tab.

```bash
python3 -I -B examples/review_demo.py --html > review.html
```

![Offline incident review with an SSH login, a root key observation and two service changes](docs/review-preview.png)

After starting the **3.1** daemon, run `sudo cerberus doctor --wait 60` and `sudo cerberus open`. Inspect one entry with `sudo cerberus open ID`. The private Telegram command `/open` shows the same queue with buttons. An SSH login and a root key entry first seen within the following 15 minutes link to each other. Timing alone cannot establish who added the key.

Once you have independently verified the change, `sudo cerberus accept ID --reason verified` records a decision about that exact service state or root key line. Confirm root keys locally after checking the fingerprint **and options**. Other observations stay open. The next observed absence retires that decision. See [review limits and audit history](docs/operations.md#individual-review-in-31).

Telegram approvals for service states and direct API explanations are separate, optional settings. Both default to off. The default Codex button prepares a request for your local MCP client. [Setup and data sent](docs/operations.md#telegram-review-and-optional-ai).

## Try 3.0.0 without root

Download the [Python 3.9+ demo](https://github.com/sg915156850-source/eyes_cerberus/releases/download/v3.0.0/eyes-cerberus-demo-3.0.0.pyz) and [SHA256SUMS](https://github.com/sg915156850-source/eyes_cerberus/releases/download/v3.0.0/SHA256SUMS) into an empty directory. Run the same SSH correlation and prioritization code used on a server against synthetic records. The demo needs no third-party packages, makes no connections and reads no host logs.

```bash
sha256sum --check --ignore-missing SHA256SUMS && python3 -I -B eyes-cerberus-demo-3.0.0.pyz
```

<details>
<summary>Run from source with Git</summary>

```bash
git clone --branch v3.0.0 https://github.com/sg915156850-source/eyes_cerberus.git
cd eyes_cerberus
python3 -I -B examples/demo.py
```

</details>

```text
Synthetic data | 4 observations in 3 groups
urgent   ssh_login_after_failures    x1
review   root_authorized_keys        x1
watch    units                       x2
SSH peer 192.0.2.14 | 5 failures before an accepted login
Verify the session with the account owner. The peer may be a relay.
```

A successful login after failures can be the owner remembering a password. Cerberus records the time, the result and the peer SSH saw. A VPN, NAT gateway or relay can sit between the server and the person. No probes or counterattacks are sent to the peer.

If the demo helped you decide what to check first, consider starring the project on GitHub.

## What to check first

| Owner's question | Terminal | Private Telegram |
|---|---|---|
| Did the scanner finish a pass recently? | `sudo cerberus doctor` | `/doctor` |
| Which changes should I review first? | `sudo cerberus triage` | `/triage` |
| Which addresses tried SSH? Did any login succeed? | `sudo cerberus sources` | `/sources` |
| Which root key fingerprints changed? | `sudo cerberus keys` | Local only |
| What opened and closed in the last day? | `sudo cerberus daily-digest --preview` | `/status` |
| What happened most recently? | `sudo cerberus digest 1` | `/alerts` |
| How much space is left? | `df -h /` | `/disk` |

`doctor`, `triage` and `sources` accept `--json`. Field names and enumerations are in English. Telegram and human-readable guidance are in Russian. The [MCP tools](#connect-codex) let an assistant explain findings in your language.

## Install on a Linux host

Choose one installation method. Review the [installer](install.sh), [configuration](etc/cerberus.env.example) and [signatures](etc/signatures/) before starting a root daemon. The first active scan records what is already present as a reference. Check a potentially compromised host independently before trusting that snapshot.

The core needs Bash 4.4+, GNU userland, procps, iproute2 and systemd. Use Python 3.9+ for the v3 views, SSH correlation and Telegram, OpenSSH client tools for key fingerprints, curl for notifications and jq for period reports. Automatic network containment uses iptables.

**Debian or Ubuntu package.** Download the [.deb package](https://github.com/sg915156850-source/eyes_cerberus/releases/download/v3.0.0/eyes-cerberus_3.0.0_all.deb) and [SHA256SUMS](https://github.com/sg915156850-source/eyes_cerberus/releases/download/v3.0.0/SHA256SUMS) into an empty directory. First installation leaves the service stopped for review.

```bash
sha256sum --check --ignore-missing SHA256SUMS && sudo apt install ./eyes-cerberus_3.0.0_all.deb
```

**From source on Debian or Ubuntu.** In a trusted checkout, run

```bash
sudo apt-get install bash coreutils procps iproute2 iptables python3 openssh-client curl jq
./install.sh --dry-run
sudo ./install.sh
```

**After either installation**, review the settings and start the service.

```bash
sudoedit /etc/eyes-cerberus/cerberus.env
sudo cerberus dryscan
sudo systemctl enable --now eyes-cerberus.service
```

After the first pass, run `sudo cerberus doctor` and `sudo cerberus triage`. A fresh heartbeat means the daemon completed a pass. Check separate coverage warnings, including SSH journal availability. `doctor` exits with status 1 when it reports an issue.

**New installs default to observation mode.** The daemon records findings and evidence locally. Set up a delivery channel if you want alerts off-host. Review what the detector flags on your workload before enabling automated responses.

**Upgrading from v2** — back up the installed code, configuration and state, then use the same installation method. For a script install, run `sudo ./install.sh` and restart the running daemon and any active Telegram listener. Existing config, signatures and baseline are retained. Verify `AUTO_RESPONSE` explicitly. The first v3 pass adds a separate local-bind reference without accepting unrelated changes. Restart your MCP client to refresh its tool list. See the [migration notes](CHANGELOG.md).

To build a Debian package from the checkout, run `make deb` and install `dist/eyes-cerberus_3.1.0_all.deb` with apt.

## How decisions are made

| Signal | Evidence | Possible automatic action with `AUTO_RESPONSE=1` |
|---|---|---|
| Known payload path or configured file digest | Matching file, metadata and local snapshot | Stop processes executing that file, copy to quarantine and set mode 000 |
| Established socket with an exact configured C2 peer | Peer address and local socket | Apply configured IP drop rules. Leave the contacted process running |
| Miner-like arguments plus high CPU | High-priority process observation | Manual review |
| Repeated SSH failures, or a later accepted login for the same account and peer | Time window and observed connection peer | Manual review |
| New listening port or a binding widened beyond loopback | Current local bind scope | Manual review. Internet reachability remains unknown |
| Root keys, accounts, sudo, PAM, cron, services, shell startup, loader or setuid changes | Differences from the reference | Manual review |
| Suspicious command, memory-backed process, volatile executable, packed file or sustained CPU | Heuristic observation | Manual review |

`HARD` marks high-priority events. Check the actual outcome in local logs and quarantine. `SOFT` observations never trigger containment. They stay open during the configured grace period after the last sighting. The default reminder interval is one day. `triage` groups open observations and lists recent HARD detections separately.

Automatic mode also applies the configured C2 IP list on daemon start. Keep `BLOCK_C2_PORTS=0` unless you intend to block those destination ports on **every** host. Turning off automatic mode does not remove existing rules. The bundled indicators have limited coverage. Keep patching, backups, access controls and independent monitoring in place.

## Get notified

Choose `NOTIFY_METHOD=telegram`, `webhook` or `email` in the root-owned configuration. Default `log` is local. For Telegram set `TG_TOKEN` and the numeric private chat ID in `TG_CHAT`, then start a conversation with the bot. Keep credentials outside Git. Restart the daemon after changing settings.

```bash
sudo systemctl restart eyes-cerberus.service
sudo cerberus notify-test
sudo cerberus daily-digest --preview
sudo systemctl enable --now eyes-cerberus-digest.timer
# Optional, for private Telegram commands only
sudo systemctl enable --now eyes-cerberus-telegram.service
```

The digest is scheduled for 09:00 UTC. In Telegram, HARD events and accepted SSH logins after repeated failures prompt immediate alerts when allowed by `NOTIFY_MIN_SEVERITY`. Other SOFT events go into the digest by default. Enable the timer or set `TG_SOFT_DIGEST_ONLY=0` to receive each eligible observation. Use one polling listener per bot, with no Telegram webhook. The bot checks both sender and chat. Default queries run locally. Asking for `/sources` sends observed peer IPs to that private chat through Telegram.

## Connect Codex

The optional [Model Context Protocol server](lib/telemetry_mcp.py) runs over stdio on the host. It opens no listening port. Python 3.11+ and the pinned MCP SDK are required only for this integration. The scanner needs no model account or API key. Model usage follows your client's own account and settings.

Use an operator account that already has permission to read the state. The default deployment protects it as root. Keep the environment and script under trusted ownership. Avoid making state public or granting an AI client extra privileges to read it. An account without state access will see coverage warnings.

```bash
# In the checkout, using Python 3.11+ with venv support
python3 -m venv "$HOME/.venvs/eyes-cerberus"
PY="$HOME/.venvs/eyes-cerberus/bin/python"
"$PY" -m pip install --only-binary=:all: -r requirements-mcp.txt
"$PY" -I -B tests/mcp_contract.py
codex mcp add eyes-cerberus -- "$PY" -I -B /opt/eyes-cerberus/lib/telemetry_mcp.py
codex mcp get eyes-cerberus
```

Start a new Codex session and try this request.

> Use Eyes Cerberus only. Check data freshness, rank the top three changes and explain what the SSH evidence supports. Give me the next safe check for each. Do not change the host.

| Tools | Result |
|---|---|
| `monitor_health`, `server_status` | Version, heartbeat, response mode, SSH availability, disk, load and memory |
| `review_findings(finding_id, offset)` · 3.1 | Ten observations or one ID, with nearby SSH and key times |
| `incident_triage(limit)` | Ranked groups, timing, current bind scope and recent HARD events |
| `ssh_activity` | Attempts, accepted logins and correlations with stable peer references |
| `alert_totals`, `recent_alerts(limit)` | Transition counts and recent sanitized events |
| `service_status(service)` | Status of Cerberus or a locally allowlisted unit |

Clients supporting MCP prompts can use `security_brief`. Limits are integers from 1 to 20. The interface exposes no shell, arbitrary file reads, enforcement tools, raw IPs, account names, process arguments, key material or evidence paths. Peer references are pseudonyms, not a guarantee of anonymity. Data returned to an AI client may enter its model context. The client's other tools and OS permissions are independent of this interface. See [Codex MCP configuration](https://developers.openai.com/codex/mcp/).

## Operate and verify

- [Operations guide](docs/operations.md) covers paths, time windows, data limits, notifications, signature updates, quarantine and rollback.
- [Security policy](SECURITY.md) covers trust boundaries and private reporting. Treat raw logs, event reports and evidence as sensitive.
- [Changelog](CHANGELOG.md) lists v3 behaviour changes. [Historical roadmap](ROADMAP.md) records earlier design decisions.

Run `make check` with Bash, Bats, ShellCheck, jq and Python 3.9+ installed. The optional MCP contract test starts a real stdio client and server with synthetic state. CI also exercises Ubuntu, Debian, AlmaLinux and Debian package installation.
