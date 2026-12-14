from collections import Counter
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap, wrpcap

import sequence_trial
from sequence_harness import build_initial_harness


AP = "aa:bb:cc:dd:ee:01"
STA = "aa:bb:cc:dd:ee:02"
FUZZER = "02:11:22:33:44:55"


def report():
    return {"format": 1, "ap": AP, "sta": STA, "channel": "36",
            "state": "associated_security_unresolved", "confidence": "low",
            "evidence": [{"kind": "data", "source": STA, "receiver": AP}],
            "target_profile": {"pair_event_counts": {"data": 5},
                               "ap_advertisements": [{"kind": "beacon", "ie_ids": [0, 1],
                                                       "evidence": {"frame_sha256": "a"}}],
                               "sta_association_requests": []}}


def config():
    return {"AP_info": {"AP_MAC_ADDRESS": AP},
            "STA_info": {"TARGETED_STA_MAC_ADDRESS": STA,
                         "TARGETED_STA_IP_ADDRESS": "192.0.2.5"},
            "ATT_interface_info": {"ATTACKING_INTERFACE": "wlan0"},
            "MONITOR_info": {"MODE": "heartbeat_beta", "PORT": 8765, "TOKEN": "test-token"}}


class SequenceTrialTests(unittest.TestCase):
    def test_feedback_proposes_a_different_next_order_without_executing_it(self):
        previous = build_initial_harness(report())
        result = {"status": "healthy_after_trial", "seed_id": "active_link_cross_family",
                  "steps": ["probe_request", "rts"], "frames_sent": 2,
                  "pair_event_counts_after": {"data": 3}}
        proposal = {"seed_id": "active_link_cross_family",
                    "sequence": ["probe_request:fuzzer", "rts:fuzzer"]}
        with patch.object(sequence_trial, "propose_with_ollama", return_value=proposal):
            next_harness = sequence_trial.propose_next_harness(report(), previous, result)
        self.assertEqual([step["frame"] for step in next_harness["seeds"][0]["steps"]],
                         ["rts", "probe_request"])
        self.assertEqual(next_harness["seeds"][0]["lineage"]["generation"], 1)
        self.assertFalse(next_harness["seeds"][0]["ready_for_transmission"])

    def test_loss_proposes_confirmation_replay_before_mutation(self):
        previous = build_initial_harness(report())
        result = {"status": "heartbeat_loss_observed", "seed_id": "active_link_cross_family",
                  "steps": ["probe_request", "rts"], "frames_sent": 2}
        with patch.object(sequence_trial, "propose_with_ollama") as model:
            next_harness = sequence_trial.propose_next_harness(report(), previous, result)
        model.assert_not_called()
        self.assertEqual(next_harness["agent"]["status"], "confirmation_replay_proposed")
        self.assertEqual([step["frame"] for step in next_harness["seeds"][0]["steps"]],
                         ["probe_request", "rts"])

    def test_builds_bounded_frames_using_selected_ap_rates_and_radio_address(self):
        beacon = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                                    addr2=AP, addr3=AP) / Dot11Beacon() /
                  Dot11Elt(ID=0, info=b"Test") / Dot11Elt(ID=1, info=b"\x82\x84\x8b\x96"))
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "ap.pcap"
            wrpcap(str(capture), [beacon])
            harness = build_initial_harness(report())
            harness["agent"] = {"selected_seed": "active_link_cross_family"}
            with patch("scapy.all.get_if_hwaddr", return_value=FUZZER):
                seed, source, frames = sequence_trial.build_trial_frames(harness, capture, "wlan0")
        self.assertEqual(source, FUZZER)
        self.assertEqual(len(frames), 3)
        self.assertEqual((frames[0][Dot11].type, frames[0][Dot11].subtype), (0, 4))
        self.assertEqual((frames[1][Dot11].type, frames[1][Dot11].subtype), (1, 11))
        self.assertEqual(frames[0].getlayer(Dot11Elt, 2).info, b"\x82\x84\x8b\x96")
        self.assertEqual(seed["disconnect_expectation"], "unexpected")

    def test_unhealthy_baseline_sends_nothing(self):
        harness = build_initial_harness(report())
        heartbeat = Mock()
        heartbeat.baseline.return_value = False
        sender = Mock()
        ready_states = []
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with patch.object(sequence_trial, "HeartbeatServer", return_value=heartbeat), patch.object(
                    sequence_trial, "verify_channel",
                ), patch.object(sequence_trial, "build_trial_frames", return_value=(
                    harness["seeds"][0], FUZZER, [RadioTap() / Dot11(type=1, subtype=11, addr1=AP, addr2=FUZZER)],
                )), patch.object(sequence_trial, "local_ipv4_for_target", return_value="192.0.2.92"):
                    result, path = sequence_trial.run_bounded_trial(
                        config(), report(), harness, Path("old.pcap"), sender=sender, pause=lambda _: None,
                        ready=lambda _url: ready_states.append(heartbeat.start.called),
                    )
                self.assertEqual(result["status"], "baseline_unhealthy")
                self.assertEqual(ready_states, [True])
                self.assertEqual(json.loads(path.read_text())["frames_sent"], 0)
                sender.assert_not_called()
            finally:
                os.chdir(previous)

    def test_healthy_trial_records_two_frames_and_feedback(self):
        harness = build_initial_harness(report())
        harness["agent"] = {"selected_seed": "active_link_cross_family"}
        heartbeat = Mock()
        heartbeat.baseline.return_value = True
        heartbeat.healthy.return_value = True
        frames = [RadioTap() / Dot11(type=0, subtype=4, addr1=AP, addr2=FUZZER, addr3=AP),
                  RadioTap() / Dot11(type=1, subtype=11, addr1=AP, addr2=FUZZER, ID=44)]
        harness["seeds"][0]["steps"] = harness["seeds"][0]["steps"][:2]
        sender = Mock()

        def fake_popen(command, **_kwargs):
            Path(command[-1]).write_bytes(b"mock capture")
            process = Mock()
            process.poll.return_value = None
            return process

        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with patch.object(sequence_trial, "HeartbeatServer", return_value=heartbeat), patch.object(
                    sequence_trial, "verify_channel",
                ), patch.object(sequence_trial, "build_trial_frames", return_value=(
                    harness["seeds"][0], FUZZER, frames,
                )), patch.object(sequence_trial, "local_ipv4_for_target", return_value="192.0.2.92"), patch.object(
                    sequence_trial.subprocess, "Popen", side_effect=fake_popen,
                ), patch.object(sequence_trial, "confirmed_loss", return_value=False), patch.object(
                    sequence_trial, "observed_trial_frames", return_value=Counter({"probe_request": 1, "rts": 1}),
                ), patch.object(sequence_trial, "observations_from_pcap", return_value=iter([])), patch.object(
                    sequence_trial, "OBSERVE_SECONDS", 0,
                ):
                    result, path = sequence_trial.run_bounded_trial(
                        config(), report(), harness, Path("old.pcap"), sender=sender, pause=lambda _: None,
                    )
                self.assertEqual(result["status"], "healthy_after_trial")
                self.assertEqual(result["frames_sent"], 2)
                self.assertEqual(sender.call_count, 2)
                self.assertEqual(json.loads(path.read_text())["own_frames_seen"]["rts"], 1)
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
