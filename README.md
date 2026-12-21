# Zimbra Outbound Spam Monitor (`zimbra-spam-monitor` v1.3.3)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/0xAndyNew/Monitor-Email-Spam-Zimbra?color=blue)](https://github.com/0xAndyNew/Monitor-Email-Spam-Zimbra/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20ZCS%208%2C%209%2C%2010-orange.svg)](#)
[![Tests](https://img.shields.io/badge/tests-16%2F16%20passing-brightgreen.svg)](tests/run_test.sh)

Ultra-lightweight multi-signal & multi-window outbound email spam detection, alerting (**Telegram** + **Email** + **Webhook** + **JSONL**), and automatic single-account locking tool for **Zimbra Collaboration Suite (ZCS)** on Linux.

> **Vietnamese Guide:** [Doc Huong Dan Su Dung & Van Hanh Tieng Viet (HDSD.md)](HDSD.md)

Built specifically for production single-server and multi-domain Zimbra servers with **ultra-low CPU/RAM footprint** (early timestamp pruning, per-second `mktime()` cache, C-speed `grep` pre-filters, native `ldapsearch` domain cache, zero background daemons, zero periodic JVM calls, self `renice`/`ionice`) and a **100% ASCII-safe English Interactive Control Panel**.

---

## Safety Guarantee (Zero Mail Server / OS Mutation)

- **Strictly READ-ONLY against Mail Server & OS configuration**: never runs `postconf -e`, `zmlocalconfig -e`, `zmprov mcf/ms/mc/md`, `zmcontrol`, `postfix reload`, `apt`/`yum`/`dnf`, `iptables`/`firewalld`, `fail2ban-client`, `sysctl`, or `systemctl`.
- Only writes to its own files (`/etc/zimbra-spam-monitor/*`, `/etc/cron.d/zimbra-spam-monitor`, `/var/lib/zimbra-spam-monitor/*`, `/var/log/zimbra-spam-monitor*`).
- Remediation is strictly scoped to **a single confirmed CRITICAL compromised account** (`zmprov ma <account> zimbraAccountStatus locked`, per-account `zmprov fc account <account>` auth cache flush, and optional targeted `postsuper -h` disabled by default).
- Every release is checked by an automated static safety audit in `tests/run_test.sh`.

---

## 1. Quick Installation from GitHub Releases (`.rpm` & `.deb`)

Use the packages in this checkout or download a published version from [GitHub Releases](https://github.com/0xAndyNew/Monitor-Email-Spam-Zimbra/releases). New installations start with automatic locking and holding disabled.

**Upgrading from v1.3.2** can retain automatic locking and a longer burst window from the old scheduling menu. Check `zimbra-spam-monitor --status` and review `AUTO_LOCK_ON_CRITICAL` and `LOOKBACK_MINUTES` in `config.conf`. The default thresholds assume a five-minute window. Use one `KEY=value` per line, quote values containing spaces and keep each warning threshold below its critical threshold. The scan stops on invalid settings.

### A. RHEL / CentOS / Rocky Linux / AlmaLinux (`.rpm`)
Run as `root` on your Zimbra server:
```bash
rpm -Uvh zimbra-spam-monitor-1.3.3-1.noarch.rpm
```
*(Or: `yum localinstall -y zimbra-spam-monitor-1.3.3-1.noarch.rpm`)*

### B. Ubuntu / Debian (`.deb`)
Run as `root` on your Zimbra server:
```bash
apt install -y ./zimbra-spam-monitor_1.3.3-1_all.deb
```
*(Or: `dpkg -i zimbra-spam-monitor_1.3.3-1_all.deb && apt-get install -f -y`)*

---

## 2. Multi-Signal & Multi-Window Spam Detection Engine

`zimbra-spam-monitor` combines **short-window burst detection (5m)**, **idempotent rolling multi-window detection (1h / 24h)** for low-and-slow spammers, **single-server `mailbox.log` + `audit.log` correlation**, and a **Composite Risk Score (0-100)**:

| # | Metric / Signal | Window & Calculation | Default `WARNING` | Default `CRITICAL` |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Messages Sent** | 5m distinct root `Queue-ID` submitted | `>= 60` msgs | `>= 150` msgs |
| **2** | **Total Recipients** | 5m deduplicated `(Queue-ID, to=<...>)` deliveries | `>= 100` rcpts | `>= 200` rcpts *(with `Msgs >= 10`)* |
| **3** | **Unique Recipients** | 5m distinct recipients *(with `Ext Domains >= 5`)* | `>= 80` rcpts | `>= 160` rcpts *(with `Msgs >= 10`)* |
| **4** | **Failed Rate (%)** | `(Deferred + Bounced + Expired) / Recipients * 100%` | `>= 30%` *(min `20` rcpts)* | `>= 50%` *(min `40` rcpts & `Msgs >= 10`)* |
| **5** | **Distinct Source /24s** | Distinct `/24` IPv4 (`/64` IPv6) nets *(incl. real Webmail `oip=` from `mailbox.log`)* | `>= 3` nets *(min `10` msgs)* | `>= 5` nets *(min `20` msgs)* |
| **6** | **Sender Spoofing** | Authenticated `sasl_username != external From` *(counted once per message)* | `>= 3` msgs | `>= 10` msgs |
| **7** | **Amavis SPAM / RBL** | Amavis verdict or a remote spam rejection such as `4.7.28`, deduplicated by root Queue-ID | `>= 3` signals | `>= 10` signals *(SASL or with volume/spoof evidence)* |
| **8** | **Account Live Queue** | Active + Deferred queue per sender *(Held `!` mail excluded)* | `>= 40` emails | `>= 100` emails |
| **9** | **Low-and-Slow (1h/24h)** | Idempotent 5m submission buckets merged via `max()` | `300/1h` or `1500/24h` | `600/1h` msgs *(24h is WARN-only)* |
| **10** | **Brute-Force / Auth** | `audit.log` + Postfix SASL failures (`>= 50`/IP summary; login after `>= 5` fails) | Consolidated / Account WARN | Never locks brute-force victims |
| **11** | **Composite Risk Score** | Weighted `0-100` score across simultaneous weak signals | `>= 60` *(>= 2 signals)* | `>= 85` *(>= 3 signals, >= 1 quality)* |

### Production Accuracy & Reliability Safeguards:
- **Account protection**
  - Automatic locking requires evidence from multiple verified submissions. Spoof, Amavis and remote spam-rejection counts are deduplicated by root Queue-ID.
  - Each mailbox send can corroborate one local root Queue-ID for the same account within five seconds. Recipients and retries share that match. Unmatched local mail is counted for alerts.
  - The monitor tracks SASL and trusted submission data through Amavis and LMTP. Queue pressure and delivery failures can raise alerts and require independent submission evidence for automatic action.
  - `MAX_LOCKS_PER_CYCLE=5` caps automatic lock and cache-flush attempts, including failures. System accounts and `PROTECTED_ACCOUNTS` stay in alert-only mode.
  - Auto-forwarding users receiving spam that remote MX (e.g. Gmail) rejects with `5.7.1` from `webmail/local` origin stay `WARNING` only unless accompanied by SASL, spoofing, or volume signals.
  - Tracks Postfix SMTP (`postfix/smtp[`), delivery error (`postfix/error[`), and single-server internal mailbox delivery post-Amavis (`postfix/lmtp[` on port 7025) while strictly ignoring incoming external deliveries.
  - Mobile 4G/5G users rotating IPs inside the same carrier `/24` subnet count as 1 subnet.
  - Retried `deferred` deliveries for the same `(root_qid, rcpt)` are deduplicated to their final status.
  - Held (`!`) queue messages are excluded from Account Queue thresholds so locked accounts stop re-alerting once held.
  - Per-account Custom Limits in `whitelist.conf` (`marketing@company.com 500 1000`) allow higher volume while still catching spoofing or malware, with automatic duplicate removal (`upsert_whitelist_entry`).
- **Immediate & Resilient Containment**:
  - A single `zmprov` invocation can lock the account, verify its status and flush its cache.
  - Failed locks and cache flushes can be retried independently of alert cooldown. Pending retries expire after 15 minutes or three total attempts. Manual unlock clears pending actions. Changes to detection thresholds or the sender's custom limits cancel pending lock retries.
  - **Desync Self-Healing**: If an admin manually unlocks an account via Zimbra Web UI and normal traffic resumes, the stale lock record is cleared cleanly; if `CRITICAL` spam resumes, it automatically `RE-LOCK`s.
  - Automatic queue holds use corroborated Queue-IDs after a confirmed lock. They follow the account protection settings.
- **Alert delivery**
  - **Outbox Retry Queue** (`/var/lib/zimbra-spam-monitor/outbox/`) retries transient delivery failures up to six times in one hour. Disabling a channel pauses retries while the expiry clock continues.
  - **Telegram Flood Protection**: Respects `429 retry_after`, enforces 4000-char cap, batches overflow beyond `MAX_ALERTS_PER_CYCLE=8` into 1 summary.
  - **Self-RBL Monitor (`--check-rbl`)**: Checks server IP against active DNSBLs (`zen.spamhaus.org`, `bl.spamcop.net`, `bl.mailspike.net`, `dnsbl-1.uceprotect.net`, `psbl.surriel.com`), treats Spamhaus `127.255.255.x` as query error (never false blacklist), alerts only on state transitions.
  - **Monitor Health Check**: Alerts if `/var/log/zimbra.log` is missing or stale (> 30m).
- **Security Hardening**:
  - Strict email validation + `stdin` `zmprov` invocation (eliminates shell/command injection).
  - Telegram Bot Token, Webhook URL, and SMTP credentials passed via `curl --config -` stdin (hidden from `ps aux`).
  - Safe `awk` config writer properly escaping `|`, `&`, `$`, `"`, `\`, `` ` ``.

---

## 3. Streamlined Interactive Control Panel

Run as `root`:
```bash
zimbra-spam-monitor
```
- Uses `whiptail` / `dialog` arrow-key TUI automatically when available.
- Use `zimbra-spam-monitor --text-menu` for plain numbered menu mode (`1..6`).

```text
==============================================================================
 ZIMBRA SPAM MONITOR v1.3.3
------------------------------------------------------------------------------
 Service: ON | Check: Every 5 mins | Auto-Lock: OFF | TG: ON | Mail: ON
------------------------------------------------------------------------------
  [1 ] Live Status & Queue
  [2 ] Alerts & Test          (Telegram / Email / Webhook / Test)
  [3 ] Spam Limits & Schedule (Limit: 100/200 | 5m | 1h: 300/600)
  [4 ] Unlock & Auto-Lock     (Auto-Lock: OFF | Queue Control)
  [5 ] Whitelist & Limits     (Trusted & Custom Per-User Limits)
  [6 ] Logs, RBL & Audit      (Service: ON | Read-Only Audit)
  [0 ] Exit
==============================================================================
```

### Key Menu Capabilities:
- **[1] Live Status & Queue**: Real-time table of recent outbound senders, Postfix queue breakdown, accurate channel readiness (`true` / `unconfigured` / `false`), and active list of locked accounts (`Locked Accounts: <count> (<list>)`).
- **[2] Alerts & Test**: Manage Telegram Bot Token & Chat ID (`[1]`), Email/SMTP settings (`[2]`), send test alerts (`[3]`), and Webhook settings (`[4]`, `generic`/`slack`/`discord`).
- **[3] Spam Limits & Schedule**:
  - `[1]` Quick Preset (`Strict 50/100` | `Normal 100/200` | `High-Volume 200/400`).
  - `[2]` sets cron independently of the burst window. Longer intervals evaluate preceding windows individually. `[3]` sets repeat cooldown.
  - `[4]` 5-minute Email Limit (`WARN_RECIPIENTS` / `CRIT_RECIPIENTS`).
  - `[5]` Failed delivery rate percentage & `[6]` Postfix queue limit per user.
  - `[7]` Hourly Limit (1h Low-and-Slow message limits).
  - `[8]` Composite Risk Score Engine toggle (`ON`/`OFF`).
- **[4] Unlock & Auto-Lock**: Toggle auto-lock (`AUTO_LOCK_ON_CRITICAL`), manage auto-hold, and unlock accounts with automatic history clearance.
- **[5] Whitelist & Limits**: Add/remove full bypass (`marketing@domain.com` or `@domain.com`) or Per-Account Custom Limits (`marketing@domain.com 500 1000`) with automatic deduplication.
- **[6] Logs, RBL & Audit**: View recent monitor logs, toggle service status (`ON`/`PAUSED`), run Self-RBL check, or launch the read-only Zimbra posture audit.

---

## 4. Direct CLI Commands

```bash
zimbra-spam-monitor                             # Open Interactive Control Panel
zimbra-spam-monitor --status                    # Live 5-min status table & Postfix queue
zimbra-spam-monitor --test                      # Send test notification (Telegram/Email/Webhook)
zimbra-spam-monitor --unlock user@dom.com       # Unlock account, clear cooldown & 1h/24h history
zimbra-spam-monitor --whitelist-add user@example.com       # Full bypass whitelist entry
zimbra-spam-monitor --whitelist-add user@example.com 500 1000  # Per-account custom WARN/CRIT limits
zimbra-spam-monitor --check-rbl                 # Read-only DNSBL blacklist check for server IP
zimbra-spam-monitor --audit                     # 100% read-only Zimbra anti-spam posture audit
```

### Sample Live Status Output (`--status`):
```text
==============================================================================
 ZIMBRA SPAM MONITOR v1.3.3 - LIVE SYSTEM STATUS (LAST 5 MINS)
==============================================================================
 Zimbra Server   : mail.company.com (103.56.158.99)
 Monitor Status  : true | Range: 5m | Cooldown: 30m | Auto-Lock: false
 Alert Channels  : TG=true | Mail=true (admin@company.com) | Webhook=false | Outbox=0
 Locked Accounts : 0 (None)
 System Outbound : 12 emails (Sent: 12 | Deferred: 0 | Bounced: 0)
 Postfix Queue   : 0 emails (Active: 0 | Deferred: 0 | Hold: 0)
------------------------------------------------------------------------------
 SENDER (5m)                | MSGS  | RCPTS (UNIQ)  | FAIL%  | IPs | SPAM/SPOOF
------------------------------------------------------------------------------
 user1@company.com          | 5     | 5 (5)         | 0.0%   | 1   | 0 / 0
 user2@company.com          | 7     | 7 (7)         | 0.0%   | 1   | 0 / 0
------------------------------------------------------------------------------
 SENDERS IN POSTFIX QUEUE         | LIVE (HOLD)  | STATUS / REASON
------------------------------------------------------------------------------
 (Mail queue is clean)
==============================================================================
```
*(Note: If Telegram or Webhook is enabled without credentials/URL configured yet, `--status` and `--audit` display `unconfigured` instead of `true`.)*

### Production Rollout Recommendations:
1. **Shadow Mode (first 24-72h)**: Set `AUTO_LOCK_ON_CRITICAL="false"` initially to observe legitimate business traffic peaks (payroll, ERP, newsletters) before enabling auto-lock.
2. **Pre-configure Whitelist & Protected Accounts**: Add bulk senders as Per-Account Custom Limits in `/etc/zimbra-spam-monitor/whitelist.conf` (e.g. `marketing@company.com 500 1000`) and list VIP/critical accounts in `PROTECTED_ACCOUNTS` (alert only).
3. **Verify Alert Channels**: Configure Telegram and/or Webhook (independent of local Postfix queue) plus optional external fallback SMTP, then verify with `--test`, `--status`, `--check-rbl`, and `--audit`.
4. **Multi-Server Zimbra Note**: On split MTA + Mailbox deployments, install on the **MTA** node and set `TRUSTED_SUBMISSION_IPS` to the Mailbox node IP (runs cleanly in MTA-log-only mode when `mailbox.log`/`audit.log` are absent).

---

## 5. Uninstall

- **RHEL / CentOS / Rocky / AlmaLinux:**
  ```bash
  rpm -e zimbra-spam-monitor
  ```
- **Ubuntu / Debian:**
  ```bash
  apt purge -y zimbra-spam-monitor
  ```

---

## 6. Building Packages & Running Tests from Source
```bash
python3 packaging/build_rpm_deb.py
bash tests/run_test.sh
python3 tests/test_regressions.py
```

---

## 7. License & Author

- Licensed under the [MIT License](LICENSE).
- Author: **0xAndyNew** -- [0xAndyNew/Monitor-Email-Spam-Zimbra](https://github.com/0xAndyNew/Monitor-Email-Spam-Zimbra)
