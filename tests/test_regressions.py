#!/usr/bin/env python3
import datetime as dt
import json
import os
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "src/zimbra-spam-monitor"
NOW = int(dt.datetime(2026, 11, 8, 15, tzinfo=dt.timezone.utc).timestamp())


class MonitorRegressions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="zsm-regression-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.state = self.work / "state"
        self.config = self.work / "config"
        self.log = self.work / "zimbra.log"
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.work),
            "TZ": "UTC",
            "LC_ALL": "C",
            "ZSM_CONFIG_FILE": str(self.config),
            "ZSM_CRON_FILE": str(self.work / "cron"),
            "ZSM_LOCALCONFIG_FILE": str(self.work / "no.xml"),
            "ZSM_HOSTNAME": "mail.company.test",
            "ZSM_HOSTNAME_CMD": "/bin/false",
            "ZSM_LDAPSEARCH_CMD": "/bin/false",
            "ZSM_HOST_CMD": "/bin/false",
            "ZSM_NSLOOKUP_CMD": "/bin/false",
            "ZSM_TG_RATE_SLEEP": "0",
        }
        self.config.write_text((ROOT / "config/config.conf").read_text())
        self.settings(
            STATE_DIR=self.state, ZIMBRA_LOG_FILE=self.log,
            ZIMBRA_MAILBOX_LOG_FILE=self.work / "mailbox",
            ZIMBRA_AUDIT_LOG_FILE=self.work / "audit",
            MONITOR_LOG_FILE=self.work / "monitor", JSON_LOG_FILE=self.work / "events",
            WHITELIST_FILE=self.work / "whitelist", INTERNAL_DOMAINS="company.test",
            SERVER_IP="203.0.113.3", TELEGRAM_ENABLED="false", EMAIL_ENABLED="false",
            RBL_CHECK_ENABLED="false", AUTO_LOCK_ON_CRITICAL="true",
        )
        self.log.touch()
        (self.work / "queue").touch()
        self.mock("postqueue", "cat queue")
        self.mock("postsuper", 'printf "%s\n" "$*" >> hold; cat >> hold; test ! -f hold_fail')
        self.mock("zmprov", 'printf "%s\n" "$*" >> actions; test ! -f lock_fail')
        self.mock("dig", 'printf "%s\n" "$*" >> dns_queries; cat dns')
        self.mock("postconf", "exit 1")
        self.mock("sendmail", "exit 1")

    def settings(self, **settings):
        with self.config.open("a") as cfg:
            for key, value in settings.items():
                cfg.write(f'\n{key}="{value}"\n')

    def mock(self, cmd, script):
        path = self.work / cmd
        path.write_text("#!/bin/bash\n" + script + "\n")
        path.chmod(0o700)
        self.env[f"ZSM_{cmd.upper()}_CMD"] = str(path)

    def command(self, offset, *args):
        return ["bash", str(MONITOR), *(args or ("--run",))], {
            "cwd": self.work, "env": dict(self.env, ZSM_NOW_EPOCH=str(NOW + offset))
        }

    def monitor(self, offset=0, *args, expected=0):
        command, options = self.command(offset, *args)
        result = subprocess.run(command, capture_output=True, text=True, timeout=20, **options)
        self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))
        if expected == 0:
            self.assertEqual(result.stderr, "")
        return result.stdout

    def read(self, file):
        path = self.work / file
        return path.read_text() if path.exists() else ""

    def events(self):
        return [json.loads(line) for line in self.read("events").splitlines()]

    def submit(self, count, *, account="user", prefix="A", offset=-60, ip="192.0.2.33",
               recipients=1, result="sent (250 Accepted)"):
        time = dt.datetime.fromtimestamp(NOW + offset, dt.timezone.utc).strftime("%b %e %H:%M:%S")
        with self.log.open("a") as log:
            for n in range(count):
                qid = f"{prefix}{n:05}"
                log.write(f"{time} mail postfix/submission/smtpd[4567]: {qid}: "
                          f"client=submission[{ip}], sasl_method=LOGIN, sasl_username={account}@company.test\n")
                for r in range(recipients):
                    log.write(f"{time} mail postfix/smtp[4568]: {qid}: to=<r{n}_{r}@partner.test>, "
                              f"relay=mail.partner.test[192.0.2.19]:25, delay=0.1, status={result}\n")

    def queue(self, count, *, account="user", prefix="A"):
        with (self.work / "queue").open("a") as output:
            for n in range(count):
                output.write(f"{prefix}{n:05} 1234 Sun Nov  8 14:58:45  {account}@company.test\n"
                             f"      r{n}@partner.test\n\n")

    def test_one_message_with_many_policy_rejections(self):
        self.submit(1, recipients=200, result="deferred (421 4.7.28 delivery rate)")
        self.monitor()
        event, = self.events()
        self.assertEqual(event["metrics"]["rbl"], 1)
        self.assertEqual(event["severity"], "WARNING")
        self.assertEqual(self.read("actions"), "")

    def test_queue_requires_verified_submissions(self):
        self.queue(101)
        self.monitor()
        self.assertEqual(self.events()[0]["metrics"]["queue_live"], 101)
        self.assertIn("insufficient verified", self.events()[0]["account_state"])
        self.assertEqual(self.read("actions"), "")

    def loopback(self, count, recipients=1):
        with self.log.open("a") as log:
            for n in range(count):
                log.write(f"Nov  8 14:59:00 mail postfix/smtpd[1234]: L{n:05}: client=localhost[127.0.0.1]\n"
                          f"Nov  8 14:59:00 mail postfix/qmgr[1235]: L{n:05}: "
                          f"from=<user@company.test>, size=2000, nrcpt={recipients}\n")
                for r in range(recipients):
                    log.write(f"Nov  8 14:59:01 mail postfix/smtp[1236]: L{n:05}: "
                              f"to=<r{n}_{r}@partner.test>, delay=1, status=sent (250 Accepted)\n")

    def mailbox_sends(self, count):
        (self.work / "mailbox").write_text(
            "2026-11-08 14:58:59,123 INFO [name=user@company.test;oip=192.0.2.99;] "
            "smtp - Sending message to MTA at 127.0.0.1\n" * count)

    def test_loopback_envelope_sender_without_mailbox_evidence(self):
        self.loopback(155)
        self.monitor()
        event, = self.events()
        self.assertIn("unverified", event["origin"])
        self.assertEqual(self.read("actions"), "")
        self.assertIn("|155|155|0|0", self.read("state/rolling_history.db"))

    def test_webmail_send_cannot_verify_unrelated_queue_ids(self):
        self.settings(AUTO_HOLD_QUEUE_ON_CRITICAL="true")
        self.loopback(155)
        self.queue(155, prefix="L")
        self.mailbox_sends(1)
        self.monitor()
        self.assertIn("unverified", self.events()[0]["origin"])
        self.assertEqual(self.read("actions"), "")
        self.assertEqual(self.read("hold"), "")
        self.assertIn("|155|155|1|1\n", self.read("state/rolling_history.db"))

    def test_webmail_send_covers_all_recipients_of_one_queue_id(self):
        self.loopback(100, recipients=2)
        self.mailbox_sends(100)
        self.monitor()
        self.assertIn("|100|200|100|200\n", self.read("state/rolling_history.db"))
        self.assertIn("zimbraAccountStatus locked", self.read("actions"))

    def test_unverified_mail_does_not_clear_a_lock(self):
        self.submit(155, offset=-360)
        self.monitor(-300)
        self.loopback(1)
        self.monitor()
        self.assertIn("user@company.test", self.read("state/locked_accounts.db"))

    def test_ipv6_subnet_normalization(self):
        for n in range(1, 6):
            self.submit(5, ip=f"2001:db8::{n}", prefix=f"A{n}")
        self.submit(5, ip="2001:0db8:0000:0000:0000:0000:0000:0001", prefix="B")
        self.monitor()
        status = self.monitor(0, "--status")
        row = next(line for line in status.splitlines() if "user@company.test" in line)
        self.assertEqual(row.split("|")[4].strip(), "1")
        self.assertEqual(self.read("actions"), "")
        for n in range(1, 6):
            self.submit(5, ip=f"2001:db8:1:{n}::2", prefix=f"C{n}")
        self.monitor()
        self.assertIn("zimbraAccountStatus locked", self.read("actions"))

    def test_hold_requires_allowed_account_and_confirmed_lock(self):
        self.settings(AUTO_HOLD_QUEUE_ON_CRITICAL="true", MAX_LOCKS_PER_CYCLE=1,
                      PROTECTED_ACCOUNTS="protected@company.test")
        for n, account in enumerate(("first", "last", "protected")):
            self.submit(155, account=account, prefix=f"A{n}")
            self.queue(1, account=account, prefix=f"A{n}")
        (self.work / "hold_fail").touch()
        self.monitor()
        self.assertEqual(self.read("hold").splitlines(), ["-h -", "A000000"])
        self.assertIn("Hold failed", self.events()[0]["account_state"])
        self.assertNotIn("last@company.test", self.read("actions"))
        self.assertNotIn("protected@company.test", self.read("actions"))
        self.settings(AUTO_LOCK_ON_CRITICAL="false")
        self.monitor(30)
        self.assertEqual(len(self.read("hold").splitlines()), 2)

    def test_unlock_is_serialized_with_scan(self):
        self.mock("postqueue", "touch queue_ready; while [[ ! -f continue_scan ]]; do sleep 0.05; done; cat queue")
        self.submit(155)
        command, options = self.command(0)
        with subprocess.Popen(command, **options) as scan:
            try:
                for _ in range(100):
                    if (self.work / "queue_ready").exists():
                        break
                    threading.Event().wait(0.05)
                self.assertTrue((self.work / "queue_ready").exists())
                result = self.monitor(1, "--unlock", "user@company.test", expected=1)
                self.assertIn("current scan", result)
            finally:
                (self.work / "continue_scan").touch()
                self.assertEqual(scan.wait(timeout=15), 0)
        self.monitor(2, "--unlock", "user@company.test")
        self.monitor(3)
        self.assertEqual(self.read("actions").count("zimbraAccountStatus locked"), 1)
        self.assertEqual(self.read("state/locked_accounts.db"), "")

    def test_config_and_whitelist_fail_closed(self):
        for limits in [("500",), ("500", "0"), ("500", "100")]:
            self.monitor(0, "--whitelist-add", "user@company.test", *limits, expected=1)
        self.assertFalse((self.work / "whitelist").exists())
        self.submit(155)
        (self.work / "whitelist").write_text("user@company.test 500\n")
        self.monitor(expected=1)
        (self.work / "whitelist").write_text("")
        self.monitor(0, "--whitelist-add", "user@company.test", "500", "1000")
        self.monitor()
        with self.config.open("a") as cfg:
            cfg.write('\nAUTO_LOCK_ON_CRITICAL="false\n')
        self.monitor(expected=1)
        self.assertEqual(self.read("actions"), "")

    def test_lock_retry_at_five_minutes_and_attempt_cap(self):
        self.settings(MAX_LOCKS_PER_CYCLE=1)
        self.submit(155, account="first")
        self.submit(154, account="second", prefix="B")
        failure = self.work / "lock_fail"
        failure.touch()
        self.monitor()
        self.assertEqual(self.read("actions").count("zimbraAccountStatus locked"), 1)
        failure.unlink()
        self.monitor(300)
        calls = self.read("actions")
        self.assertEqual(calls.count("ma first@company.test zimbraAccountStatus locked"), 2)
        self.assertIn("fc account first@company.test", calls)
        self.assertEqual(self.read("state/pending_remediation.db"), "")

    def test_changed_custom_limits_cancel_old_lock_retry(self):
        self.submit(155)
        failure = self.work / "lock_fail"
        failure.touch()
        self.monitor()
        failure.unlink()
        (self.work / "whitelist").write_text("user@company.test 500 1000\n")
        self.monitor(300)
        self.assertEqual(self.read("actions").count("zimbraAccountStatus locked"), 1)
        self.assertEqual(self.read("state/pending_remediation.db"), "")

    def test_changed_global_limits_cancel_retry_but_allow_fresh_detection(self):
        self.submit(155)
        failure = self.work / "lock_fail"
        failure.touch()
        self.monitor()
        failure.unlink()
        self.settings(CRIT_MESSAGES_SENT=180)
        self.monitor(30)
        self.assertEqual(self.read("actions").count("zimbraAccountStatus locked"), 1)
        self.assertEqual(self.read("state/pending_remediation.db"), "")
        self.submit(30, prefix="B", offset=40)
        self.monitor(60)
        self.assertIn("fc account user@company.test", self.read("actions"))

    def test_config_typo_or_reversed_limits_never_lock(self):
        self.submit(155)
        config = self.config.read_text()
        for setting in ['AUTO_LOCK_ON_CRITICAL = "false"', 'PROTECTED_ACCOUNTS= "user@company.test"',
                        'PROTECTED_ACCOUNTS="user@company.test;other@company.test"',
                        'PROTECTED_ACOUNT="user@company.test"', "CRIT_MESSAGES_SENT=2",
                        "CRIT_FAILED_RATE_PCT=30", "SOURCE_IP_COUNT_MODE=typo"]:
            with self.subTest(setting=setting):
                self.config.write_text(config + "\n" + setting + "\nMAX_LOCKS_PER_CYCLE=2\n")
                self.monitor(expected=1)
        self.config.write_text(config)
        (self.work / "whitelist").mkdir()
        self.monitor(expected=1)
        self.assertIn("Cannot read whitelist", self.read("monitor"))
        self.assertEqual(self.read("actions"), "")

    def test_threshold_menu_updates_are_atomic(self):
        functions = MONITOR.read_text(encoding="ascii").split("# ENTRYPOINT\n", 1)[0]
        before = self.config.read_bytes()
        for limits, expected in [("400 200", 1), ("300 600", 0)]:
            result = subprocess.run(
                ["bash", "-s"], cwd=self.work, env=self.env, text=True, capture_output=True,
                input=functions + f"\nload_config || exit 2\napply_email_volume_limits {limits}\n",
                timeout=10)
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected:
                self.assertEqual(self.config.read_bytes(), before)
        self.assertIn("WARN_RECIPIENTS=300\n", self.config.read_text())
        self.assertIn("CRIT_RECIPIENTS=600\n", self.config.read_text())
        self.assertIn("CRIT_MESSAGES_SENT=450\n", self.config.read_text())

    def test_telegram_html_escape(self):
        functions = MONITOR.read_text(encoding="ascii").split("# ENTRYPOINT\n", 1)[0]
        result = subprocess.run(
            ["bash", "-s"], cwd=self.work, env=self.env, text=True, capture_output=True,
            input=functions + '\nhtml_escape "A < B & 155 >= 150"\n', timeout=10, check=True)
        self.assertEqual(result.stdout, "A &lt; B &amp; 155 &gt;= 150")

    def test_failed_cache_flush_is_retried_separately(self):
        self.mock("zmprov", 'echo "$*" >> actions; [[ "$1" != fc || ! -e cache_fail ]]')
        failure = self.work / "cache_fail"
        failure.touch()
        self.submit(155)
        self.monitor()
        self.assertIn("cache flush failed", self.events()[0]["account_state"])
        failure.unlink()
        self.monitor(300)
        self.assertEqual(self.read("actions").count("zimbraAccountStatus locked"), 1)
        self.assertEqual(self.read("actions").count("fc account user@company.test"), 2)
        self.assertIn("retry succeeded", self.events()[-1]["account_state"])

    def test_production_zmprov_batch_checks_status_and_partial_failure(self):
        functions = MONITOR.read_text(encoding="ascii").split("# ENTRYPOINT\n", 1)[0]
        batch = self.work / "batch"
        cases = [
            ("zimbraAccountStatus: locked", 0, 0),
            ("zimbraAccountStatus: locked\nERROR: cache unavailable", 0, 10),
            ("zimbraAccountStatus: locked", 124, 10),
            ("zimbraAccountStatus: active", 0, 1),
            ("", 10, 1),
        ]
        for output, command_rc, expected in cases:
            with self.subTest(output=output, command_rc=command_rc):
                batch.write_text('#!/bin/bash\ncat > batch_input\nprintf "%s\\n" "$1"\nexit "$2"\n')
                batch.chmod(0o700)
                result = subprocess.run(
                    ["bash", "-s", "--", str(batch), output, str(command_rc)],
                    input=functions + '\nrun_zmprov_lock_batch user@company.test "$1" "$2" "$3"\n',
                    text=True, cwd=self.work, env=self.env, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(self.read("batch_input").splitlines(), [
                    "ma user@company.test zimbraAccountStatus locked",
                    "ga user@company.test zimbraAccountStatus",
                    "fc account user@company.test",
                ])

    @contextmanager
    def webhook(self, status):
        received = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status[0])
                self.end_headers()

            def log_message(self, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), Receiver) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.settings(WEBHOOK_ENABLED="true",
                          WEBHOOK_URL=f"http://127.0.0.1:{server.server_port}/events")
            try:
                yield received
            finally:
                server.shutdown()
                thread.join()

    def test_webhook_http_result_and_outbox(self):
        status = [503]
        with self.webhook(status) as received:
            self.submit(60)
            self.monitor()
            self.assertEqual(len(list((self.state / "outbox").glob("*.msg"))), 1)
            self.assertIn("HTTP 503", self.read("monitor"))
            status[0] = 204
            self.monitor(300)
            self.assertEqual(len(received), 2)
            self.assertEqual(list((self.state / "outbox").glob("*.msg")), [])

    def test_webhook_overflow_and_digest(self):
        self.settings(MAX_ALERTS_PER_CYCLE=1, DAILY_SUMMARY_ENABLED="true", DAILY_SUMMARY_HOUR="15")
        with self.webhook([204]) as received:
            for n in range(3):
                self.submit(60, account=f"user{n}", prefix=f"A{n}")
            self.monitor()
            self.monitor(60)
            self.assertEqual([event["event"] for event in received],
                             ["spam_alert", "spam_overflow", "daily_digest"])
            self.assertEqual(received[1]["count"], 2)

    def test_disabled_webhook_preserves_distinct_queued_addresses(self):
        status = [503]
        with self.webhook(status) as received:
            self.submit(60, account="one+two")
            self.submit(60, account="one_two", prefix="B")
            self.monitor()
            outbox = self.state / "outbox"
            self.assertEqual(len(list(outbox.glob("*.msg"))), 2)
            self.settings(WEBHOOK_ENABLED="false")
            self.monitor(300)
            self.assertEqual(len(received), 2)
            self.assertEqual(len(list(outbox.glob("*.msg"))), 2)
            self.assertNotIn("Delivered queued outbox", self.read("monitor"))
            status[0] = 204
            self.settings(WEBHOOK_ENABLED="true")
            self.monitor(600)
            self.assertEqual(sorted(event["sender"] for event in received[2:]),
                             ["one+two@company.test", "one_two@company.test"])
            self.assertEqual(list(outbox.glob("*.msg")), [])

    def test_brute_force_keys_do_not_use_pid_or_shared_nat(self):
        with self.log.open("a") as log:
            for n in range(55):
                log.write(f"Nov  8 14:59:00 mail postfix/smtpd[{1230 + n%5}]: warning: "
                          "unknown[192.0.2.44]: SASL LOGIN authentication failed: authentication failure\n")
        failures = ["2026-11-08 14:59:00,100 WARN [oip=192.0.2.5;] security - "
                    f"cmd=Auth; account=employee{n}@company.test; error=authentication failed;\n"
                    for n in range(50)]
        (self.work / "audit").write_text("".join(failures) +
                                      "2026-11-08 14:59:05,100 INFO [oip=192.0.2.5;] security - "
                                      "cmd=Auth; account=other@company.test; protocol=soap;\n")
        self.monitor()
        self.assertIn("|192.0.2.44|auth-bruteforce|", self.read("state/attacker_ips.log"))
        self.assertFalse(any(event.get("sender") == "other@company.test" for event in self.events()))

    def test_history_keeps_complete_bucket_and_new_mail_after_unlock(self):
        self.submit(40, offset=1)
        self.monitor(2)
        self.submit(45, offset=205, prefix="B")
        self.monitor(302)
        self.assertIn("|user@company.test|85|85|", self.read("state/rolling_history.db"))
        self.monitor(303, "--unlock", "user@company.test")
        self.submit(2, offset=306, prefix="C")
        self.monitor(360)
        self.monitor(606)
        self.assertIn("|user@company.test|2|2|", self.read("state/rolling_history.db"))

    def test_logrotate_and_postqueue_failure(self):
        self.submit(155)
        self.log.rename(self.log.with_suffix(".log.1"))
        self.log.touch()
        self.mock("postqueue", "exit 1")
        self.monitor()
        self.assertIn("zimbraAccountStatus locked", self.read("actions"))
        self.assertFalse(self.events()[0]["queue_available"])
        status = self.monitor(0, "--status")
        self.assertIn("Unavailable (postqueue", status)
        self.assertNotIn("Mail queue is clean", status)

    def test_rbl_manual_check_and_unavailable_resolver(self):
        self.settings(RBL_CHECK_ENABLED="true", RBL_CHECK_INTERVAL_MINUTES=1, RBL_PROVIDERS="dnsbl.example")
        response = self.work / "dns"
        response.write_text("example. 60 IN A 127.0.0.2\n")
        self.monitor(0, "--check-rbl", expected=1)
        self.assertFalse((self.state / "rbl_state.db").exists())
        self.monitor()
        response.write_text("example. 60 IN A 127.255.255.254\n")
        self.monitor(60)
        response.write_text(";; ->>HEADER<<- status: SERVFAIL,\n")
        self.monitor(120)
        self.assertEqual([event["severity"] for event in self.events()], ["CRITICAL"])
        response.write_text(";; ->>HEADER<<- status: NXDOMAIN,\n")
        self.monitor(180)
        self.assertEqual([event["severity"] for event in self.events()], ["CRITICAL", "RECOVERY"])

    def test_dns_cache_works_across_processes(self):
        self.settings(SERVER_IP="auto")
        (self.work / "dns").write_text("203.0.113.18\n")
        for offset in [0, 60, 86400]:
            self.assertIn("203.0.113.18", self.monitor(offset, "--status"))
        self.assertEqual(len(self.read("dns_queries").splitlines()), 2)

    def test_long_cron_interval_uses_separate_burst_windows(self):
        (self.work / "cron").write_text("*/30 * * * * root /usr/bin/zimbra-spam-monitor --run\n")
        for n in range(6):
            self.submit(25, account="regular", prefix=f"A{n}", offset=-60-n*300)
        self.submit(155, account="burst", prefix="B", offset=-660)
        self.monitor()
        self.assertNotIn("regular@company.test", self.read("actions"))
        self.assertIn("ma burst@company.test zimbraAccountStatus locked", self.read("actions"))
        event, = self.events()
        self.assertEqual(event["window_minutes"], 5)
        self.assertEqual(event["window_end_epoch"], NOW - 600)
        self.assertEqual(event["metrics"]["msgs"], 155)

    def test_custom_window_has_accurate_json_labels(self):
        self.settings(LOOKBACK_MINUTES=10)
        self.submit(60, offset=-500)
        self.monitor()
        event, = self.events()
        self.assertEqual(event["window_minutes"], 10)
        self.assertEqual(event["metrics"]["msgs"], 60)
        self.assertNotIn("msgs_5m", event["metrics"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
