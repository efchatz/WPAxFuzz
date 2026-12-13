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
        report = {"state": "unknown", "confidence": "none", "observations": 0, "evidence": []}
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)
                Path("src").mkdir()
                Path("src/config.json").write_text(json.dumps(config))
                with patch("sys.stdout", new_callable=io.StringIO), patch("setup.main", return_value=0) as wizard, patch.object(
                    sequence_mode, "observe_pair", return_value=report,
                ) as observe, patch("builtins.input", side_effect=["", ""]):
                    self.assertEqual(sequence_mode.run_observer_mode(), 0)
                wizard.assert_not_called()
                observe.assert_called_once_with("wlan0", "36", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
                saved = list(Path("Logs").glob("link-observation-*.json"))
                self.assertEqual(len(saved), 1)
                self.assertEqual(json.loads(saved[0].read_text())["state"], "unknown")
            finally:
                os.chdir(previous)

    def test_capture_is_passive_and_temporary(self):
        def capture(command, **_kwargs):
            Path(command[-1]).write_bytes(b"capture")
            return type("Result", (), {"returncode": 0, "stderr": ""})()

        with patch.object(sequence_mode.subprocess, "run", side_effect=capture) as run, patch.object(
            sequence_mode, "observations_from_pcap", return_value=iter([
                {"time": 1.0, "kind": "data", "source": "aa:bb:cc:dd:ee:02"},
            ]),
        ):
            report = sequence_mode.observe_pair("wlan0", "36", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", seconds=5)
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["tshark", "-i", "wlan0", "-a"])
        self.assertEqual(command[4], "duration:5")
        self.assertFalse(Path(command[-1]).exists())
        self.assertEqual(report["state"], "associated_security_unresolved")


if __name__ == "__main__":
    unittest.main()
