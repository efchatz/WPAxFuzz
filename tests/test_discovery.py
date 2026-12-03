import json
from ipaddress import IPv4Network
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import fuzz
import beta_fuzzer
import network_discovery
import setup
from fuzzer_init import FuzzerConfig


class DiscoveryTests(unittest.TestCase):
    def test_scan_uses_noninteractive_mode_and_reports_early_exit(self):
        with patch.object(network_discovery.subprocess, "Popen") as launch:
            launch.return_value.wait.return_value = 1
            launch.return_value.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "airodump-ng exited with status 1"):
                network_discovery.scan("wlan0", 1)
        command = launch.call_args.args[0]
        self.assertIn("--background", command)
        self.assertEqual(command[command.index("--background") + 1], "1")
        self.assertEqual(command[command.index("--band") + 1], "abg")
        self.assertEqual(launch.call_args.kwargs["stdin"], network_discovery.subprocess.DEVNULL)

    def test_airodump_csv_keeps_station_association(self):
        rows = (
            "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
            "AA:BB:CC:DD:EE:01, t, t, 6, 54, WPA2, CCMP, PSK, -40, 4, 0, 0.0.0.0, 7, TestNet,\n"
            "\n"
            "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
            "AA:BB:CC:DD:EE:02, t, t, -50, 3, AA:BB:CC:DD:EE:01,\n"
            "AA:BB:CC:DD:EE:03, t, t, -50, 3, (not associated),\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.csv"
            path.write_text(rows, encoding="utf-8")
            aps, stations = network_discovery.parse_airodump_csv(path)
        self.assertEqual(aps, {"aa:bb:cc:dd:ee:01": ("TestNet", 6)})
        self.assertEqual(stations, {"aa:bb:cc:dd:ee:02": "aa:bb:cc:dd:ee:01"})

    def test_tshark_reads_radio_addresses_and_ignores_payload_sender(self):
        rows = (
            "98:2c:c6:df:bd:d4\t36\t9a:a4:b6:d0:36:ef\t98:2c:c6:df:bd:d4\n"
            "98:2c:c6:df:bd:d4\t36\t98:2c:c6:df:bd:d4\tda:28:5e:6e:c0:fe\n"
            "98:2c:c6:df:bd:d4\t36\t98:2c:c6:df:bd:d4\tff:ff:ff:ff:ff:ff\n"
            "98:2c:c6:df:bd:d4\t10\t98:2c:c6:df:bd:d4\tec:31:11:40:2f:8e\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "frames.tsv"
            path.write_text(rows, encoding="utf-8")
            stations = network_discovery.parse_tshark_stations(path, 36)
        self.assertEqual(stations, {
            "9a:a4:b6:d0:36:ef": "98:2c:c6:df:bd:d4",
            "da:28:5e:6e:c0:fe": "98:2c:c6:df:bd:d4",
        })

    def test_arp_reports_only_valid_ipv4_entries(self):
        output = "? (192.0.2.5) at AA:BB:CC:DD:EE:02 [ether] on eth0\n? (bad) at AA:BB:CC:DD:EE:03 [ether] on eth0\n"
        with patch("network_discovery.subprocess.run") as command:
            command.return_value.stdout = output
            self.assertEqual(network_discovery.arp_addresses(), {"aa:bb:cc:dd:ee:02": "192.0.2.5"})
            command.assert_called_once_with(["arp", "-a"], capture_output=True, text=True, check=False)

    def test_active_arp_matches_ipv4_to_mac_on_bounded_lan(self):
        output = "192.0.2.3\tAA:BB:CC:DD:EE:02\ninvalid\tAA:BB:CC:DD:EE:03\n"
        with patch.object(network_discovery, "routed_ipv4_network", return_value=("eth0", IPv4Network("192.0.2.0/29"))), patch.object(
            network_discovery.subprocess, "run"
        ) as command:
            command.return_value.returncode = 0
            command.return_value.stdout = output
            self.assertEqual(network_discovery.active_arp_addresses(), {"aa:bb:cc:dd:ee:02": "192.0.2.3"})
        self.assertEqual(command.call_args.args[0], ["arp-scan", "--interface", "eth0", "--quiet", "--retry=3", "192.0.2.0/29"])

    def test_active_arp_rejects_large_networks(self):
        with self.assertRaisesRegex(RuntimeError, "too large"):
            network_discovery.active_arp_addresses("eth0", "192.0.0.0/16")

    def test_ping_sweep_probes_each_host_and_reads_neighbor_table(self):
        peers = {"aa:bb:cc:dd:ee:02": "192.0.2.2"}
        with patch.object(network_discovery.subprocess, "run") as command, patch.object(
            network_discovery, "arp_addresses", return_value=peers
        ) as neighbors:
            result = network_discovery.ping_subnet_addresses("eth0", "192.0.2.0/29")
        self.assertEqual(result, peers)
        self.assertEqual(sorted(call.args[0][-1] for call in command.call_args_list),
                         [f"192.0.2.{number}" for number in range(1, 7)])
        neighbors.assert_called_once_with()

    def test_ping_sweep_rejects_large_networks(self):
        with self.assertRaisesRegex(RuntimeError, "too large"):
            network_discovery.ping_subnet_addresses("eth0", "192.0.0.0/16")

    def test_setup_selects_discovered_ap_and_associated_station(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text('{"AP_info":{"AP_MAC_ADDRESS":"ff:ff:ff:ff:ff:ff"}}', encoding="utf-8")
            answers = iter(["1", "6", "1", "", "N", "N"])
            with patch.object(setup, "CONFIG_PATH", path), patch("builtins.input", side_effect=lambda _: next(answers)), patch.object(
                setup, "scan", return_value=({"aa:bb:cc:dd:ee:01": ("TestNet", 6)}, {"aa:bb:cc:dd:ee:02": "aa:bb:cc:dd:ee:01"})
            ), patch.object(setup, "scan_stations_tshark", return_value={}), patch.object(setup, "ping_subnet_addresses", return_value={"aa:bb:cc:dd:ee:02": "192.0.2.5"}), patch.object(setup, "arp_addresses", return_value={}), patch.object(
                setup, "active_arp_addresses", return_value={}
            ), patch.object(setup.subprocess, "run") as command:
                command.return_value.returncode = 0
                self.assertEqual(setup.main(["--seconds", "1", "--interface", "wlan0"]), 0)
            config = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(config["AP_info"]["AP_MAC_ADDRESS"], "aa:bb:cc:dd:ee:01")
            self.assertEqual(config["STA_info"]["TARGETED_STA_MAC_ADDRESS"], "aa:bb:cc:dd:ee:02")
            self.assertEqual(config["STA_info"]["TARGETED_STA_IP_ADDRESS"], "192.0.2.5")

    def test_setup_follows_station_to_other_radio_of_same_network(self):
        aps = {
            "aa:bb:cc:dd:ee:01": ("TestNet", 6),
            "aa:bb:cc:dd:ee:03": ("TestNet", 36),
        }
        station = "aa:bb:cc:dd:ee:02"
        observations = [{}, {station: "aa:bb:cc:dd:ee:03"}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            answers = iter(["1", "", "1", "", "N", "N"])
            with patch.object(setup, "CONFIG_PATH", path), patch("builtins.input", side_effect=lambda _: next(answers)), patch.object(
                setup, "scan", return_value=(aps, {})
            ) as scans, patch.object(setup, "scan_stations_tshark", side_effect=observations) as captures, patch.object(setup, "ping_subnet_addresses", return_value={}), patch.object(setup, "arp_addresses", return_value={}), patch.object(
                setup, "active_arp_addresses", return_value={station: "192.0.2.5"}
            ), patch.object(setup.subprocess, "run") as command:
                command.return_value.returncode = 0
                self.assertEqual(setup.main(["--seconds", "1", "--interface", "wlan0"]), 0)
            config = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(scans.call_count, 1)
            self.assertEqual([call.args[2] for call in captures.call_args_list], [6, 36])
            self.assertEqual(config["AP_info"]["AP_MAC_ADDRESS"], "aa:bb:cc:dd:ee:03")
            self.assertEqual(config["AP_info"]["AP_CHANNEL"], "36")

    def test_setup_saves_verified_heartbeat_for_selected_station(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            answers = iter(["1", "", "1", "", "N", "y"])
            monitoring = {"MODE": "heartbeat_beta", "PORT": 8765, "TOKEN": "sample-token"}
            with patch.object(setup, "CONFIG_PATH", path), patch("builtins.input", side_effect=lambda _: next(answers)), patch.object(
                setup, "scan", return_value=({"aa:bb:cc:dd:ee:01": ("TestNet", 6)}, {})
            ), patch.object(setup, "scan_stations_tshark", return_value={"aa:bb:cc:dd:ee:02": "aa:bb:cc:dd:ee:01"}), patch.object(
                setup, "ping_subnet_addresses", return_value={"aa:bb:cc:dd:ee:02": "192.0.2.5"}
            ), patch.object(setup, "arp_addresses", return_value={}), patch.object(
                setup, "active_arp_addresses", return_value={}
            ), patch.object(setup, "configure_heartbeat", return_value=monitoring) as verify, patch.object(
                setup.subprocess, "run"
            ) as command:
                command.return_value.returncode = 0
                self.assertEqual(setup.main(["--seconds", "1", "--interface", "wlan0"]), 0)
            verify.assert_called_once_with("192.0.2.5")
            self.assertEqual(json.loads(path.read_text())["MONITOR_info"], monitoring)

    def test_heartbeat_setup_requires_target_page_baseline(self):
        with patch.object(setup, "ask", return_value="8765"), patch("builtins.input", return_value=""), patch.object(
            beta_fuzzer, "HeartbeatServer"
        ) as server_type, patch.object(beta_fuzzer, "local_ipv4_for_target", return_value="192.0.2.92"):
            server_type.return_value.token = "persisted-token"
            server_type.return_value.baseline.return_value = True
            result = setup.configure_heartbeat("192.0.2.5")
        self.assertEqual(result, {"MODE": "heartbeat_beta", "PORT": 8765, "TOKEN": "persisted-token"})
        server_type.assert_called_once_with("192.0.2.5", 8765)
        server_type.return_value.start.assert_called_once_with()
        server_type.return_value.stop.assert_called_once_with()

    def test_failed_radio_scan_does_not_offer_or_save_old_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            previous = '{"AP_info":{"AP_MAC_ADDRESS":"ff:ff:ff:ff:ff:ff"}}'
            path.write_text(previous, encoding="utf-8")
            with patch.object(setup, "CONFIG_PATH", path), patch.object(setup, "ping_subnet_addresses", return_value={}), patch.object(setup, "scan", side_effect=RuntimeError("radio unavailable")), patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
                self.assertEqual(setup.main(["--seconds", "1", "--interface", "wlan0"]), 2)
            self.assertEqual(path.read_text(encoding="utf-8"), previous)

    def test_no_associated_station_does_not_save_a_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            answers = iter(["1", "6"])
            with patch.object(setup, "CONFIG_PATH", path), patch("builtins.input", side_effect=lambda _: next(answers)), patch.object(
                setup, "scan", return_value=({"aa:bb:cc:dd:ee:01": ("TestNet", 6)}, {})
            ), patch.object(setup, "scan_stations_tshark", return_value={}), patch.object(setup, "ping_subnet_addresses", return_value={}), patch.object(setup, "arp_addresses", return_value={}):
                self.assertEqual(setup.main(["--seconds", "1", "--interface", "wlan0"]), 2)
            self.assertFalse(path.exists())

    def test_fuzzer_discovery_can_run_before_menu(self):
        config = FuzzerConfig("aa:bb:cc:dd:ee:01", "wlan0", "aa:bb:cc:dd:ee:02", "TestNet")
        with patch("fuzzer_init.load_config", return_value=config), patch("setup.main", return_value=2) as discover, patch.object(
            sys, "stdin"
        ) as stdin:
            stdin.isatty.return_value = True
            self.assertEqual(fuzz.main(["--discover"]), 2)
        discover.assert_called_once_with([])


if __name__ == "__main__":
    unittest.main()
