"""Offline v3 contract tests. No real SSH logs, services or messages."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from observations import alert_summary, recent_events, sensor_health, ssh_sources, triage
from ssh_activity import MAX_PEERS, MAX_ROWS, findings, save, summarize
from telegram_poll import answer, owner_text
from telemetry import doctor, load_services


NOW = 1797853940


def record(offset=0, success=False, peer="192.0.2.3", user="operator", **metadata):
    decision = "Accepted" if success else "Failed"
    return json.dumps({
        "_EXE": "/usr/sbin/sshd", "_UID": "0", "__REALTIME_TIMESTAMP": str((NOW + offset) * 1000000),
        "MESSAGE": f"{decision} password for {user} from {peer} port 5678 ssh2", **metadata,
    })


class Views(unittest.TestCase):
    def setUp(self):
        target = tempfile.TemporaryDirectory()
        self.addCleanup(target.cleanup)
        self.state = Path(target.name)

    def test_exact_peer_account_order_and_redaction(self):
        events = [record(-1, True), record(-3), record(-2, peer="::ffff:192.0.2.3")]
        result = summarize(events, NOW, 2)
        self.assertEqual((result["correlated"], result["sources"]), (1, 1))
        self.assertEqual(result["peers"][0]["prior_failures"], 2)
        self.assertNotIn("operator", json.dumps(result))
        self.assertIn("SOFT|ssh_login_after_failures|-|", next(findings(result)))
        save(self.state, result)
        private = ssh_sources(self.state, reveal=True, now=NOW)
        public = ssh_sources(self.state, now=NOW)
        self.assertNotIn("192.0.2.", json.dumps(public))
        self.assertEqual(private["peers"][0]["peer"], "192.0.2.3")
        self.assertEqual(private["peers"][0]["peer_ref"], public["peers"][0]["peer_ref"])

    def test_invalid_user_nat_and_success_before_failure(self):
        for events in (
            [record(-1), record(0, True, user="other")],
            [record(-1), record(0, True, peer="192.0.2.4")],
            [record(-1, True), record()],
            [record(-1, user="invalid user operator"), record(0, True)],
        ):
            self.assertEqual(summarize(events, NOW, 1)["correlated"], 0)

    def test_success_resets_counter_and_window_is_bounded(self):
        events = [record(-4), record(-3, True), record(-2), record(-1, True), record(1), record(-901)]
        result = summarize(events, NOW, 2)
        self.assertEqual((result["failed"], result["accepted"], result["correlated"]), (2, 2, 0))

    def test_journal_trust_and_malformed_records(self):
        result = summarize(["{}", "not-json", "null", record(_EXE="/usr/bin/logger"),
                            record(_UID="999"), record(peer="999.999.999.999"),
                            record(MESSAGE=["unexpected"]), record(peer="::"),
                            record(user="operator from 192.0.2.9"), record(_EXE=["x"])], NOW, 1)
        self.assertEqual(result["sources"], 0)

    def test_flood_has_bounded_peers_and_keeps_correlation(self):
        events = [record(-5, peer=f"2001:db8::{i:x}") for i in range(1, MAX_ROWS)]
        events.append(record(-1, True, peer="2001:db8::1"))
        result = summarize(events, NOW, 1)
        self.assertTrue(result["capped"])
        self.assertEqual(len(result["peers"]), MAX_PEERS)
        self.assertEqual(result["peers"][0]["correlated"], 1)

    def test_sources_unavailable_and_stale(self):
        self.assertEqual(ssh_sources(self.state)["status"], "unavailable")
        save(self.state, summarize([], NOW, 5))
        self.assertEqual(ssh_sources(self.state, now=NOW + 3600)["status"], "stale")
        self.assertEqual(ssh_sources(self.state, now=NOW)["status"], "ok")
        save(self.state, {"status": "ok", "checked_at": NOW, "peers": "raw-secret"})
        self.assertEqual(ssh_sources(self.state)["status"], "unavailable")

    def test_state_data_never_echoes_arbitrary_fields(self):
        data = summarize([record()], NOW, 1)
        data["peers"][0]["note"] = "private"
        save(self.state, data)
        self.assertNotIn("private", json.dumps(ssh_sources(self.state, now=NOW)))
        data["peers"][0]["peer"] = "private"
        save(self.state, data)
        self.assertEqual(ssh_sources(self.state, now=NOW)["status"], "unavailable")

    def test_malformed_events_rotation_and_typed_limits(self):
        (self.state / "events.jsonl").write_text(
            'null\n{"category":[],"severity":"HARD","ts":{},"detail":"secret"}\n{broken\n')
        (self.state / "events.jsonl.1").write_text(
            '{"severity":"SOFT","category":"new_listener","detail":"new LISTEN port 8080 private"}\n')
        events = recent_events(self.state)
        self.assertEqual(events[0]["category"], "other")
        self.assertIsNone(events[0]["timestamp_utc"])
        self.assertEqual(events[1]["port"], 8080)
        self.assertNotIn("private", json.dumps(events))
        for value in (True, 1.0, "4", 21, 0, -1):
            with self.assertRaises(ValueError):
                recent_events(self.state, value)
            with self.assertRaises(ValueError):
                triage(self.state, value)

    def test_heartbeat_and_coverage(self):
        self.assertEqual(sensor_health(self.state)["heartbeat"], "unavailable")
        (self.state / "heartbeat").write_text(f"{NOW}\t3.0.0\t30\t1\t1\t0\n")
        self.assertEqual(sensor_health(self.state, NOW)["response_mode"], "dry_run")
        self.assertEqual(sensor_health(self.state, NOW + 1000)["heartbeat"], "stale")
        self.assertEqual(ssh_sources(self.state)["status"], "disabled")
        (self.state / "heartbeat").write_text("private\n")
        self.assertEqual(sensor_health(self.state)["heartbeat"], "unavailable")
        with patch("telemetry.service_snapshot", return_value={"status": "active"}):
            self.assertIn("heartbeat_unavailable", doctor(self.state)["issues"])

    def test_triage_groups_and_never_treats_hard_as_open(self):
        keys = ["persistence|new in units: hidden", "persistence|new in units: private",
                "persistence|new in root_authorized_keys: credential", "new_listener|new LISTEN port 81",
                "new_listener|new LISTEN port 82", "ssh_login_after_failures|peer=192.0.2.3 login=1234"]
        (self.state / "alert_state.tsv").write_text(
            "".join(f"{NOW}\t{NOW}\t{NOW - i}\t{key}\n" for i, key in enumerate(keys)) + "broken\n")
        (self.state / "events.jsonl").write_text(
            '{"severity":"HARD","category":"miner","ts":"2026-12-21T11:00:00+00:00","detail":"private"}\n')
        with patch("observations.listener_scopes", return_value={81: "loopback", 82: "non_loopback"}):
            data = triage(self.state, now=NOW)
        self.assertEqual(data["open_findings"], 6)
        self.assertEqual(data["state_status"], "partial")
        self.assertEqual(data["group_count"], 5)
        self.assertEqual(len(data["recent_hard"]), 1)
        self.assertEqual(data["groups"][0]["priority"], "urgent")
        self.assertEqual(data["groups"][1]["surface"], "root_authorized_keys")
        self.assertEqual(data["groups"][2]["port"], 82)
        self.assertEqual(sum(row["count"] for row in data["groups"]), 6)
        for word in ("hidden", "private", "credential", "192.0.2.3"):
            self.assertNotIn(word, json.dumps(data))

    def test_history_only_trusted_labels(self):
        (self.state / "alert_history.tsv.1").write_text(
            f"{NOW}\topened\tprivate\n{NOW+20}\thard\tfileless\n{NOW-90000}\tclosed\tminer\n")
        counts = alert_summary(self.state, NOW)
        self.assertEqual(sum(counts["opened"].values()), 1)
        self.assertEqual(counts["hard"], {})
        self.assertNotIn("private", json.dumps(counts))

    def test_service_aliases_have_strict_syntax(self):
        (self.state / "services.tsv").write_text(
            "db\tDatabase\tdatabase.service\ncerberus\tBad\tbad.service\n"
            "bad\tService\t--help.service\nmore\tBad\t../secret.service\n")
        services = load_services(self.state)
        self.assertEqual(set(services), {"cerberus", "db"})
        self.assertEqual(services["cerberus"][1], "eyes-cerberus.service")

    def test_local_ssh_history_and_telegram_owner_gate(self):
        data = summarize([record()], NOW, 1)
        save(self.state, data)
        with patch("observations.time.time", return_value=NOW):
            self.assertIn("192.0.2.3", answer("/sources", self.state))
            self.assertNotIn("192.0.2.3", answer("/triage", self.state))
        msg = dict(date=NOW, text="/sources", chat=dict(type="private", id=7))
        self.assertIsNone(owner_text({"message": {**msg, "from": {"id": 8}}}, 7, NOW))
        self.assertEqual(owner_text({"message": {**msg, "from": {"id": 7}}}, 7, NOW), "/sources")


if __name__ == "__main__":
    unittest.main()
