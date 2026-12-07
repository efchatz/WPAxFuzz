import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.request import urlopen

import beta_fuzzer
from cli_input import MenuBack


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
        ), patch.object(beta_fuzzer, "choose_generators", return_value=[
            ("test/first", lambda: b"A"), ("test/second", lambda: b"B"),
        ]), patch.object(
            beta_fuzzer, "ask_positive_int", side_effect=[4, 5, 1],
        ), patch.object(beta_fuzzer, "HeartbeatServer") as server_type, patch.object(
            beta_fuzzer, "EventLog"
        ), patch.object(beta_fuzzer, "BetaRunner") as runner_type, patch.object(
            beta_fuzzer, "local_ipv4_for_target", return_value="192.0.2.92",
        ), patch("setup.main") as wizard:
            runner_type.return_value.run.side_effect = [
                {"status": "no_failure", "frames_sent": 3},
                {"status": "no_failure", "frames_sent": 2},
            ]
            status = beta_fuzzer.run_beta_menu("old-ap", "old-sta", "old-interface", "OldNet")
        self.assertEqual(status, 0)
        server_type.assert_called_once_with("192.0.2.5", 8765, "persisted-token")
        self.assertEqual([call.kwargs["max_frames"] for call in runner_type.call_args_list], [3, 2])
        self.assertEqual([call.kwargs["batch_size"] for call in runner_type.call_args_list], [4, 4])
        self.assertEqual([call.kwargs["starting_send_id"] for call in runner_type.call_args_list], [0, 3])
        wizard.assert_not_called()

    def test_batch_size_requires_an_explicit_value(self):
        with patch("builtins.input", side_effect=("", "7")) as prompt:
            self.assertEqual(beta_fuzzer.ask_positive_int("Total frames per batch", None, 32), 7)
        self.assertEqual(prompt.call_count, 2)

    def test_back_from_total_frames_returns_to_batch_size(self):
        with patch("builtins.input", side_effect=("4", "b", "8", "200", "2")):
            self.assertEqual(beta_fuzzer.choose_run_size(3), (8, 200, 2))

    def test_back_from_cycle_count_returns_to_per_cycle_budget(self):
        with patch("builtins.input", side_effect=("4", "200", "b", "300", "2")):
            self.assertEqual(beta_fuzzer.choose_run_size(3), (4, 300, 2))

    def test_observed_loss_is_logged_and_group_skipped_in_later_cycles(self):
        groups = [(name, lambda: b"A") for name in ("first", "second", "third")]
        outcomes = [
            {"status": "no_failure", "frames_sent": 2},
            {"status": "heartbeat_loss_observed", "frames_sent": 2, "candidate_ids": [3]},
            {"status": "no_failure", "frames_sent": 2},
            {"status": "no_failure", "frames_sent": 3},
            {"status": "no_failure", "frames_sent": 3},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = beta_fuzzer.EventLog(path)
            with patch.object(beta_fuzzer, "BetaRunner") as runner_type, patch.object(
                beta_fuzzer, "wait_for_recovery", return_value=True,
            ) as recovery:
                runner_type.return_value.run.side_effect = outcomes
                result = beta_fuzzer.run_fuzz_cycles(
                    Mock(), Mock(), groups, "wlan0", events,
                    batch_size=4, max_frames=6, cycles=2,
                )
            events.close()
            records = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual(result["status"], "observed_losses")
        self.assertEqual(result["cycles_completed"], 2)
        self.assertEqual(result["excluded_groups"], ["second"])
        recovery.assert_called_once()
        self.assertEqual([call.kwargs["field_group"] for call in runner_type.call_args_list],
                         ["first", "second", "third", "first", "third"])
        self.assertEqual([call.kwargs["max_frames"] for call in runner_type.call_args_list], [2, 2, 2, 3, 3])
        self.assertEqual([record["cycle"] for record in records if record["kind"] == "cycle_complete"], [1, 2])
        self.assertEqual([record["field_group"] for record in records if record["kind"] == "field_group_excluded"],
                         ["second"])

    def test_recovery_timeout_stops_before_the_next_field_group(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            with patch.object(beta_fuzzer, "BetaRunner") as runner_type, patch.object(
                beta_fuzzer, "wait_for_recovery", return_value=False,
            ):
                runner_type.return_value.run.side_effect = [
                    {"status": "heartbeat_loss_observed", "frames_sent": 1},
                    {"status": "no_failure", "frames_sent": 1},
                ]
                result = beta_fuzzer.run_fuzz_cycles(
                    Mock(), Mock(), [("first", lambda: b"A"), ("second", lambda: b"B")],
                    "wlan0", events, batch_size=1, max_frames=2, cycles=2,
                )
            events.close()
        self.assertEqual(runner_type.call_count, 1)
        self.assertEqual(result["status"], "recovery_timeout")
        self.assertEqual(result["excluded_groups"], ["first"])

    def test_inconclusive_loss_stops_remaining_cycles(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            with patch.object(beta_fuzzer, "BetaRunner") as runner_type:
                runner_type.return_value.run.return_value = {"status": "inconclusive", "frames_sent": 1}
                result = beta_fuzzer.run_fuzz_cycles(
                    Mock(), Mock(), [("first", lambda: b"A")], "wlan0", events,
                    batch_size=1, max_frames=1, cycles=3,
                )
            events.close()
        self.assertEqual(runner_type.call_count, 1)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["cycles_completed"], 0)

    def test_all_groups_excluded_ends_session_early(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = beta_fuzzer.EventLog(path)
            with patch.object(beta_fuzzer, "BetaRunner") as runner_type:
                runner_type.return_value.run.return_value = {
                    "status": "heartbeat_loss_observed", "frames_sent": 1,
                }
                result = beta_fuzzer.run_fuzz_cycles(
                    Mock(), Mock(), [("only", lambda: b"A")], "wlan0", events,
                    batch_size=1, max_frames=1, cycles=3,
                )
            events.close()
            records = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual(runner_type.call_count, 1)
        self.assertEqual(result["cycles_completed"], 1)
        self.assertIn("only", result["excluded_groups"])
        self.assertIn("all_groups_excluded", [record["kind"] for record in records])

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
            with self.subTest(family=family), patch.object(beta_fuzzer, "choose_menu", return_value=family) as menus, patch(
                "cli_menu.choose_frame", return_value=1
            ), patch.object(beta_fuzzer, "read_mode", return_value="standard"), patch(
                "cli_menu.read_direction", return_value=1
            ):
                groups = beta_fuzzer.choose_generators(
                    "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "wlan0", "TestNet",
                )
                self.assertGreater(len(groups), 1)
                for label, generator in groups:
                    self.assertTrue(bytes(generator()))
                    self.assertIn("/", label)
                menus.assert_called_once()

    def test_authentication_standard_includes_allowed_values(self):
        with patch.object(beta_fuzzer, "choose_menu", return_value=1), patch(
            "cli_menu.choose_frame", return_value=8,
            ), patch.object(beta_fuzzer, "read_mode", return_value="standard"):
            groups = beta_fuzzer.choose_generators(
                "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "wlan0", "TestNet",
            )
        self.assertIn("allowed values", groups[-1][0])
        for label, generator in groups:
            with self.subTest(field_group=label):
                self.assertTrue(bytes(generator()))

    def test_back_from_frame_subtype_returns_to_mutation_mode(self):
        with patch.object(beta_fuzzer, "read_mode", side_effect=("standard", "random")) as mode, patch(
            "cli_menu.choose_frame", side_effect=(MenuBack(), 2),
        ):
            groups = beta_fuzzer.choose_generators(
                "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "wlan0", "TestNet", family=1,
            )
        self.assertEqual(mode.call_count, 2)
        self.assertIn("Probe request", groups[0][0])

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
            with patch.object(beta_fuzzer, "sleep"), patch.object(beta_fuzzer, "INTER_GROUP_WASHOUT_SECONDS", 0):
                result = runner.run()
            events.close()
        self.assertEqual(result, {"status": "no_failure", "frames_sent": 3})
        self.assertEqual(sender.call_count, 3)

    def test_delayed_loss_during_washout_keeps_previous_field_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            events = beta_fuzzer.EventLog(Path(directory) / "events.jsonl")
            heartbeat = Mock()
            heartbeat.baseline.return_value = True
            heartbeat.healthy.return_value = False
            runner = beta_fuzzer.BetaRunner(
                heartbeat, Mock(), lambda: b"A", "wlan0", events,
                batch_size=1, max_frames=1, field_group="authentication/status",
            )
            clock = [0.0]

            def advance(seconds):
                clock[0] += seconds

            def completed_trial(frames, phase):
                runner.send_frame(frames[0], phase)
                return False

            with patch.object(beta_fuzzer, "monotonic", side_effect=lambda: clock[0]), patch.object(
                beta_fuzzer, "sleep", side_effect=advance,
            ), patch.object(runner, "trial", side_effect=completed_trial), patch.object(
                runner, "replay", side_effect=AssertionError("fuzzing must not replay"),
            ) as replay:
                result = runner.run()
            events.close()
        self.assertEqual(result["status"], "heartbeat_loss_observed")
        self.assertEqual(result["candidate_ids"], [1])
        replay.assert_not_called()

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
