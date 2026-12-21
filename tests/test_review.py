"""3.1 offline review tests. Neither a real Telegram bot nor API access is used."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from assistant_review import explain, summary
from review import ReviewError, accept, identifier, queue, render
from telegram_poll import ReviewMenu, owner_callback, poll
from telemetry import doctor, doctor_text, wait_for_pass

SSH = "peer=192.0.2.3 login={} method=password failures=5"
KEY = 'new in root_authorized_keys: command="secret" ssh-ed25519 private-key'
UNIT = "new in units: payroll.service enabled"


class Review(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        env = patch.dict(os.environ, {"TG_ALLOW_ACCEPT": "0", "DRY_RUN": "0", "TG_AI_MODEL": "",
                                      "CERBERUS_CONF_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)
        self.now = int(time.time())
        self.heartbeat = self.state / "heartbeat"
        self.start = self.state / "starting"
        self.heartbeat.write_text(f"{self.now}\t3.1.0\t30\t0\t0\t1\n")
        self.alerts = self.state / "alert_state.tsv"
        self.records = [(self.now - 100, "ssh_login_after_failures", SSH.format(self.now - 120)),
                        (self.now, "persistence", KEY), (self.now, "persistence", UNIT)]
        self.write_rows()
        self.login, self.key, self.unit = [identifier(*r) for r in self.records]

    def write_rows(self):
        self.alerts.write_text("".join(f"{self.now}\t{self.now}\t{first}\t{cat}|{detail}\n"
                                       for first, cat, detail in self.records))

    @patch("telemetry.service_snapshot", return_value={"status": "active"})
    def test_startup_is_bounded_and_never_healthy(self, service):
        self.heartbeat.unlink()
        self.start.write_text(f"{os.getpid()}\t{self.now}\n")
        data = wait_for_pass(self.state, 0)
        self.assertEqual(data["phase"], "starting")
        self.assertIn("first_pass_pending", data["issues"])
        self.assertNotIn("heartbeat_unavailable", doctor_text(data))
        self.start.write_text(f"{os.getpid()}\t{self.now-121}\n")
        self.assertIn("heartbeat_unavailable", doctor_text(doctor(self.state)))
        self.start.write_text("malformed")
        self.assertEqual(doctor(self.state)["phase"], "degraded")
        service.return_value = {"status": "failed"}
        self.start.write_text(f"{os.getpid()}\t{self.now}\n")
        self.assertIn("service_failed", doctor_text(doctor(self.state)))

    def test_wait_returns_after_completion(self):
        with patch("telemetry.doctor", side_effect=[{"phase": "starting"}, {"phase": "ready"}]), \
                patch("telemetry.time.sleep") as sleep:
            self.assertEqual(wait_for_pass(self.state, 1)["phase"], "ready")
            sleep.assert_called_once()

    def test_related_login_time_and_redaction(self):
        data = queue(self.state)
        self.assertEqual(data["items"][0]["nearby"], [
            dict(id=self.key, kind="root_key", seconds_to_key_observation=120)])
        self.assertEqual(queue(self.state, self.key)["items"][0]["nearby"][0]["id"], self.login)
        self.assertIn("Совпадение по времени", render(queue(self.state, self.login), True))
        with patch("assistant_review.doctor", return_value={"phase": "ready", "service": "active",
                                                          "monitor": {"heartbeat": "fresh"}, "ssh": "ok"}):
            reduced = json.dumps(summary(self.state, self.login))
        for value in ("192.0.2.3", "payroll", "secret", "private-key"):
            self.assertNotIn(value, json.dumps(data) + reduced)
        self.assertNotIn(self.key, reduced)
        self.assertNotIn("peer_ref", reduced)
        self.assertEqual(queue(self.state, offset=2, limit=1)["items"][0]["id"], self.unit)

    def test_outside_window_or_before_login(self):
        for when in (self.now-1000, self.now-121):
            self.records[1] = (when, "persistence", KEY)
            self.write_rows()
            self.assertEqual(queue(self.state, self.login)["items"][0]["nearby"], [])
        with self.assertRaises(ReviewError):
            queue(self.state, "../../")

    @patch("review._verify", return_value=True)
    def test_failures_preserve_other_findings_and_never_approve(self, verify):
        ref = self.state / "baseline"
        ref.mkdir()
        (ref / "units").touch()
        original = self.alerts.read_bytes()
        with patch("review._save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                accept(self.state, self.unit, "verified")
        self.assertEqual(self.alerts.read_bytes(), original)
        self.assertFalse((ref / "reviewed.json").exists())
        self.alerts.write_bytes(original + b"bad row\n")
        with self.assertRaises(ReviewError):
            accept(self.state, self.unit, "verified")
        self.alerts.write_bytes(original)
        self.heartbeat.write_text(f"{self.now-600}\t3.1.0\t30\t0\t0\t1\n")
        with self.assertRaises(ReviewError):
            accept(self.state, self.unit, "verified")
        self.assertEqual(self.alerts.read_bytes(), original)
        self.assertFalse((ref / "reviewed.json").exists())

    def test_generated_demo_is_self_contained_and_synthetic(self):
        import subprocess
        demo = Path(__file__).resolve().parents[1] / "examples/review_demo.py"
        html = subprocess.check_output([sys.executable, "-I", "-B", str(demo), "--html"], cwd=self.state)
        self.assertIn(b'"seconds_to_key_observation": 120', html)
        self.assertNotIn(b"192.0.2.14", html)
        self.assertNotIn(b"/*SAMPLE*/null", html)
        self.assertIn(b"connect-src 'none'", html)

    def test_callback_identity_private_and_age(self):
        msg = {"chat": {"type": "private", "id": 7}, "date": self.now, "from": {"is_bot": True}}
        query = {"message": msg, "from": {"id": 7}, "data": "approve:" + self.unit}
        self.assertEqual(owner_callback(query, 7, self.now), query["data"])
        for bad in [dict(query, **{"from": {"id": 8}}), dict(query, message={}),
                    dict(query, message=dict(msg, chat={"type": "group", "id": 7})),
                    dict(query, message=dict(msg, chat={"type": "private", "id": 9})),
                    dict(query, message=dict(msg, date=self.now-301))]:
            self.assertIsNone(owner_callback(bad, 7, self.now))

    def test_default_no_writes_or_spend(self):
        menu = ReviewMenu(self.state)
        old = self.alerts.read_bytes()
        with patch("telegram_poll.explain") as api, patch("telegram_poll.accept") as change:
            self.assertIn("Codex", menu.handle("ai:" + self.login)[0])
            self.assertNotIn("approve:", str(menu.handle("view:" + self.unit)))
            with self.assertRaises(ReviewError):
                menu.handle("approve:" + self.unit)
            api.assert_not_called()
            change.assert_not_called()
        self.assertEqual(old, self.alerts.read_bytes())

    @patch.dict(os.environ, {"TG_ALLOW_ACCEPT": "1"})
    def test_approval_two_steps_replay_rollback_and_timeout(self):
        menu = ReviewMenu(self.state)
        with self.assertRaises(ReviewError):
            menu.handle("approve:" + self.key)
        with patch("telegram_poll.accept", return_value="OK") as change:
            token = menu.handle("approve:" + self.unit)[1][0][0]["callback_data"]
            change.assert_not_called()
            menu.handle("view:" + self.unit)
            with self.assertRaises(ReviewError):
                menu.handle(token)
            with patch("telegram_poll.time.monotonic", return_value=0):
                token = menu.handle("approve:" + self.unit)[1][0][0]["callback_data"]
            with patch("telegram_poll.time.monotonic", return_value=61):
                with self.assertRaises(ReviewError):
                    menu.handle(token)
            token = menu.handle("approve:" + self.unit)[1][0][0]["callback_data"]
            self.assertEqual(menu.handle(token)[0], "OK")
            with self.assertRaises(ReviewError):
                menu.handle(token)
            change.assert_called_once_with(self.state, self.unit, "verified", telegram=True)

    def test_callback_end_to_end(self):
        msg = {"chat": {"type": "private", "id": 42}, "date": self.now, "from": {"is_bot": True}}
        query = {"message": msg, "from": {"id": 42}, "data": "view:" + self.login, "id": "test"}
        batches = iter([[{"update_id": 1, "callback_query": query},
                         {"update_id": 2, "callback_query": {**query, "from": {"id": 999}}}]])
        sent = []

        def request(method, params, timeout=None):
            if method == "getUpdates":
                self.assertIn("callback_query", params["allowed_updates"])
                return next(batches)
            if method == "sendMessage":
                sent.append(params)
            return True

        with self.assertRaises(StopIteration):
            poll(42, self.state, request)
        self.assertEqual(len(sent), 1)
        self.assertIn("120 с", sent[0]["text"])
        self.assertIn("view:" + self.key, str(sent[0]["reply_markup"]))
        self.assertNotIn("private-key", str(sent))

    @patch.dict(os.environ, {"TG_AI_MODEL": "test-model"})
    def test_paid_request_requires_unique_confirmation(self):
        menu = ReviewMenu(self.state)
        with patch("telegram_poll.explain", return_value="test ответ") as api:
            token = menu.handle("ai:" + self.login)[1][0][0]["callback_data"]
            api.assert_not_called()
            self.assertEqual(menu.handle(token)[0], "test ответ")
            with self.assertRaises(ReviewError):
                menu.handle(token)
            token = menu.handle("ai:" + self.login)[1][0][0]["callback_data"]
            with self.assertRaises(ReviewError):
                menu.handle(token)
            api.assert_called_once()

    @patch("assistant_review.build_opener")
    @patch("assistant_review._key", return_value="FAKE-CREDENTIAL")
    @patch("telemetry.service_snapshot", return_value={"status": "active"})
    def test_ai_transport_mock(self, service, key, opener):
        result = {"status": "completed", "output": [
            {"type": "reasoning"},
            {"type": "message", "content": [{"type": "output_text", "text": "test ответ"}]}]}
        opener.return_value.open.return_value = io.BytesIO(json.dumps(result).encode())
        self.assertIn("test ответ", explain(self.state, self.login, "test-model"))
        req = opener.return_value.open.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.openai.com/v1/responses")
        body = json.loads(req.data)
        self.assertFalse(body["store"])
        self.assertNotIn("tools", body)
        for word in ("192.0.2.3", "FAKE-CREDENTIAL", self.key, self.login, "secret", "payroll"):
            self.assertNotIn(word, body["input"])
        opener.return_value.open.side_effect = OSError("private-error")
        with self.assertRaises(ReviewError) as err:
            explain(self.state, self.login, "test-model")
        self.assertNotIn("private-error", str(err.exception))


if __name__ == "__main__":
    unittest.main()
