import json
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sequence_mode


class SequenceModeTests(unittest.TestCase):
    def test_saved_target_drives_capture_without_restarting_discovery(self):
        config = {
            "AP_info": {"AP_MAC_ADDRESS": "aa:bb:cc:dd:ee:01", "AP_CHANNEL": "36"},
            "STA_info": {"TARGETED_STA_MAC_ADDRESS": "aa:bb:cc:dd:ee:02"},
            "ATT_interface_info": {"ATTACKING_INTERFACE": "wlan0"},
        }
        report = {"format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
                  "state": "unknown", "confidence": "none", "observations": 0, "evidence": [],
                  "capture_channel_end": "36",
                  "target_profile": {"ap_advertisements": [], "sta_association_requests": [],
                                     "pair_event_counts": {}}}
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)
                Path("src").mkdir()
                Path("src/config.json").write_text(json.dumps(config))
                with patch("sys.stdout", new_callable=io.StringIO), patch("setup.main", return_value=0) as wizard, patch.object(
                    sequence_mode, "observe_pair", return_value=report,
                ) as observe, patch("builtins.input", side_effect=["", "", ""]):
                    self.assertEqual(sequence_mode.run_observer_mode(), 0)
                wizard.assert_not_called()
                observe.assert_called_once()
                self.assertEqual(observe.call_args.args,
                                 ("wlan0", "36", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"))
                self.assertEqual(observe.call_args.kwargs["capture_path"].parent, Path("Logs"))
                saved = [path for path in Path("Logs").glob("link-observation-*.json")
                         if not path.name.endswith("-harness.json")]
                self.assertEqual(len(saved), 1)
                self.assertEqual(json.loads(saved[0].read_text())["state"], "unknown")
                harnesses = list(Path("Logs").glob("link-observation-*-harness.json"))
                self.assertEqual(len(harnesses), 1)
                self.assertEqual(json.loads(harnesses[0].read_text())["seeds"][0]["id"],
                                 "state_evidence_needed")
            finally:
                os.chdir(previous)

    def test_capture_is_passive_and_retained_with_profile(self):
        def capture(command, **_kwargs):
            if command[:3] == ["iw", "dev", "wlan0"]:
                stdout = "\tchannel 36 (5180 MHz)\n" if command[-1] == "info" else ""
                return type("Result", (), {"returncode": 0, "stderr": "", "stdout": stdout})()
            Path(command[-1]).write_bytes(b"capture")
            return type("Result", (), {"returncode": 0, "stderr": "", "stdout": ""})()

        with tempfile.TemporaryDirectory() as directory:
            capture_path = Path(directory) / "link.pcapng"
            with patch.object(sequence_mode.subprocess, "run", side_effect=capture) as run, patch.object(
                sequence_mode, "observations_from_pcap", return_value=iter([
                    {"time": 1.0, "kind": "data", "source": "aa:bb:cc:dd:ee:02"},
                ]),
            ), patch.object(sequence_mode, "target_profile_from_pcap", return_value={"ap_advertisements": []}):
                report = sequence_mode.observe_pair("wlan0", "36", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02",
                                                    capture_path=capture_path, seconds=5)
            self.assertTrue(capture_path.exists())
            self.assertEqual(report["capture_bytes"], len(b"capture"))
            self.assertEqual(report["capture_channel_end"], "36")
        self.assertEqual(run.call_args_list[0].args[0],
                         ["iw", "dev", "wlan0", "set", "channel", "36"])
        command = run.call_args_list[2].args[0]
        self.assertEqual(command[:4], ["tshark", "-i", "wlan0", "-a"])
        self.assertEqual(command[4], "duration:5")
        self.assertEqual(Path(command[-1]), capture_path)
        self.assertEqual(report["state"], "associated_security_unresolved")

    def test_default_capture_window_is_two_minutes(self):
        self.assertEqual(sequence_mode.CAPTURE_SECONDS, 120)

    def test_next_trial_needs_enter_and_reuses_observation(self):
        config = {"AP_info": {"AP_MAC_ADDRESS": "aa:bb:cc:dd:ee:01", "AP_CHANNEL": "36"},
                  "STA_info": {"TARGETED_STA_MAC_ADDRESS": "aa:bb:cc:dd:ee:02",
                               "TARGETED_STA_IP_ADDRESS": "192.0.2.5"},
                  "ATT_interface_info": {"ATTACKING_INTERFACE": "wlan0"},
                  "MONITOR_info": {"MODE": "heartbeat_beta", "PORT": 8765, "TOKEN": "test"}}
        report = {"format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
                  "state": "unknown", "confidence": "none", "observations": 0, "evidence": [],
                  "capture_channel_end": "36",
                  "target_profile": {"ap_advertisements": [], "sta_association_requests": [],
                                     "pair_event_counts": {}}}
        first = {"agent": {"status": "accepted"}, "seeds": []}
        next_plan = {"agent": {"status": "accepted_feedback_proposal"},
                     "seeds": [{"steps": [{"frame": "rts"}]}]}
        outcome = {"status": "healthy_after_trial", "frames_sent": 2,
                   "event_log": "Logs/trial.jsonl"}
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)
                Path("src").mkdir()
                Path("src/config.json").write_text(json.dumps(config))
                with patch("sys.stdout", new_callable=io.StringIO), patch.object(
                    sequence_mode, "observe_pair", return_value=report,
                ) as observe, patch.object(
                    sequence_mode, "build_initial_harness", return_value=first,
                ), patch("beta_fuzzer.local_ipv4_for_target", return_value="192.0.2.10"), patch(
                    "sequence_trial.run_bounded_trial", side_effect=[
                        (outcome, Path("Logs/trial-1.json")),
                        ({"status": "baseline_unhealthy", "frames_sent": 0,
                          "event_log": "Logs/trial-2.jsonl"}, Path("Logs/trial-2.json")),
                    ],
                ) as trial, patch("sequence_trial.propose_next_harness", return_value=next_plan), patch(
                    "builtins.input", side_effect=["", "y", "", ""],
                ):
                    self.assertEqual(sequence_mode.run_observer_mode(), 0)
                observe.assert_called_once()
                self.assertEqual(trial.call_count, 2)
                self.assertTrue(list(Path("Logs").glob("*-cycle-2-harness.json")))
            finally:
                os.chdir(previous)

    def test_wrong_radio_channel_stops_before_capture(self):
        result = type("Result", (), {"returncode": 0, "stderr": "",
                                     "stdout": "channel 104 (5520 MHz)"})()
        with tempfile.TemporaryDirectory() as directory, patch.object(
            sequence_mode.subprocess, "run", return_value=result,
        ) as run:
            with self.assertRaisesRegex(RuntimeError, "not confirmed on channel 36"):
                sequence_mode.observe_pair("wlan0", "36", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02",
                                           capture_path=Path(directory) / "capture.pcapng", seconds=5)
        self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
