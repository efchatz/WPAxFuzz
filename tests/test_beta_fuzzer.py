import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.request import urlopen

import beta_fuzzer


class HeartbeatStub:
    def baseline(self, timeout=30):
        return True

    def healthy(self):
        return True


class BetaFuzzerTests(unittest.TestCase):
    def test_beta_starts_wizard_when_target_has_no_heartbeat_setup(self):
        with patch.object(Path, "read_text", return_value='{"MONITOR_info":{}}'), patch(
            "setup.main", return_value=2,
        ) as wizard:
            status = beta_fuzzer.run_beta_menu("ap", "sta", "wlan0", "TestNet")
        self.assertEqual(status, 2)
        wizard.assert_called_once_with([])

    def test_beta_reuses_wizard_target_and_heartbeat_settings(self):
        config = {
            "AP_info": {"AP_SSID": "TestNet", "AP_MAC_ADDRESS": "aa:bb:cc:dd:ee:01", "AP_CHANNEL": "36"},
            "STA_info": {"TARGETED_STA_MAC_ADDRESS": "aa:bb:cc:dd:ee:02", "TARGETED_STA_IP_ADDRESS": "192.0.2.5"},
            "ATT_interface_info": {"ATTACKING_INTERFACE": "wlan0"},
            "MONITOR_info": {"MODE": "heartbeat_beta", "PORT": 8765, "TOKEN": "persisted-token"},
        }
        with patch.object(Path, "read_text", return_value=json.dumps(config)), patch.object(
            beta_fuzzer, "choose_menu", return_value=1,
        ), patch.object(beta_fuzzer, "choose_generator", return_value=(lambda: b"A", "test/frame")), patch.object(
            beta_fuzzer, "ask_positive_int", side_effect=[4, 1],
        ), patch.object(beta_fuzzer, "HeartbeatServer") as server_type, patch.object(
            beta_fuzzer, "EventLog"
        ), patch.object(beta_fuzzer, "BetaRunner") as runner_type, patch.object(
            beta_fuzzer, "local_ipv4_for_target", return_value="192.0.2.92",
        ), patch("setup.main") as wizard:
            runner_type.return_value.run.return_value = {"status": "no_failure", "frames_sent": 1}
            status = beta_fuzzer.run_beta_menu("old-ap", "old-sta", "old-interface", "OldNet")
        self.assertEqual(status, 0)
        server_type.assert_called_once_with("192.0.2.5", 8765, "persisted-token")
        wizard.assert_not_called()

    def test_failed_heartbeat_baseline_sends_no_frames(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            heartbeat = Mock()
            heartbeat.baseline.return_value = False
            sender = Mock()
            runner = beta_fuzzer.BetaRunner(heartbeat, sender, lambda: b"A", "wlan0", events)
            result = runner.run()
            events.close()
        self.assertEqual(result["status"], "baseline_failed")
        sender.assert_not_called()

    def test_heartbeat_page_accepts_target_and_records_beat(self):
        heartbeat = beta_fuzzer.HeartbeatServer("127.0.0.1", 0, "persisted-token")
        heartbeat.start()
        try:
            port = heartbeat._server.server_address[1]
            with urlopen(f"http://127.0.0.1:{port}/", timeout=3) as response:
                self.assertIn(b"Keep this page open", response.read())
            with urlopen(f"http://127.0.0.1:{port}/heartbeat?token={heartbeat.token}", timeout=3) as response:
                self.assertEqual(response.status, 204)
            self.assertTrue(heartbeat.healthy())
            self.assertEqual(heartbeat.token, "persisted-token")
        finally:
            heartbeat.stop()
        restarted = beta_fuzzer.HeartbeatServer("127.0.0.1", port, "persisted-token")
        restarted.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/heartbeat?token=persisted-token", timeout=3) as response:
                self.assertEqual(response.status, 204)
            self.assertTrue(restarted.healthy())
        finally:
            restarted.stop()

    def test_beta_generator_uses_existing_frame_families(self):
        for family in (1, 2, 3):
            with self.subTest(family=family), patch.object(beta_fuzzer, "choose_menu", side_effect=[family, 1]), patch.object(
                beta_fuzzer, "choose_frame", return_value=1
            ), patch.object(beta_fuzzer, "read_mode", return_value="standard"), patch.object(
                beta_fuzzer, "read_direction", return_value=1
            ):
                generator, label = beta_fuzzer.choose_generator(
                    "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "wlan0", "TestNet",
                )
                self.assertTrue(bytes(generator()))
                self.assertIn("/", label)

    def test_only_completed_sends_are_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = beta_fuzzer.EventLog(path)
            sender = Mock(side_effect=[None, OSError("radio unavailable")])
            runner = beta_fuzzer.BetaRunner(HeartbeatStub(), sender, lambda: b"A", "wlan0", events)
            runner.send_frame(b"A", "discovery")
            with self.assertRaisesRegex(OSError, "radio unavailable"):
                runner.send_frame(b"B", "discovery")
            events.close()
            records = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["frame_hex"], "41")
        self.assertEqual(records[0]["send_id"], 1)
        self.assertEqual(len(runner.sent), 1)

    def test_discovery_sends_bounded_batches_without_claiming_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            sender = Mock()
            runner = beta_fuzzer.BetaRunner(
                HeartbeatStub(), sender, lambda: b"A", "wlan0", events,
                batch_size=2, max_frames=3,
            )
            with patch.object(beta_fuzzer, "sleep"):
                result = runner.run()
            events.close()
        self.assertEqual(result, {"status": "no_failure", "frames_sent": 3})
        self.assertEqual(sender.call_count, 3)

    def test_confirmation_requires_three_consecutive_misses(self):
        events = Mock()
        heartbeat = Mock()
        heartbeat.healthy.side_effect = [False, False, True, False, False, False]
        with patch.object(beta_fuzzer, "sleep"):
            self.assertFalse(beta_fuzzer.confirmed_loss(heartbeat, events, "test"))
            self.assertTrue(beta_fuzzer.confirmed_loss(heartbeat, events, "test"))

    def test_replay_halves_candidates_then_repeats_single_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            runner = beta_fuzzer.BetaRunner(HeartbeatStub(), Mock(), lambda: b"A", "wlan0", events)
            candidates = [(0.0, index, bytes([value])) for index, value in enumerate(b"ABCD", 1)]
            with patch.object(runner, "recover", return_value=True), patch.object(
                runner, "trial", side_effect=lambda frames, phase: b"B" in frames,
            ) as trial:
                result = runner.replay(candidates)
            events.close()
        self.assertEqual(result["status"], "reproduced_single_frame")
        self.assertEqual(result["candidate_ids"], [2])
        self.assertGreaterEqual(trial.call_count, 5)


if __name__ == "__main__":
    unittest.main()
