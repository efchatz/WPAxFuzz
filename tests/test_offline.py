"""Run from the repository root with python -m unittest discover -s tests."""

import contextlib
from datetime import datetime
from ipaddress import IPv4Network
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

import fuzz
from cli_input import MenuQuit, read_menu_choice, read_mode
from cli_menu import MAIN_OPTIONS, choose_frame, clear_screen
from Connection_monitors.AlivenessCheck import AllvCheck
from fuzzer_init import ConfigError, FuzzerConfig, load_config
from Logging import LogFiles
from src.graphs import graphss


ROOT = Path(__file__).resolve().parents[1]
CONFIG = FuzzerConfig("example-ap", "example-interface", "example-station", "caf\u00e9")


class ConfigurationTests(unittest.TestCase):
    def test_loads_utf8_configuration_using_existing_keys(self):
        data = {
            "AP_info": {"AP_MAC_ADDRESS": CONFIG.targeted_AP, "AP_SSID": CONFIG.real_ap_ssid},
            "ATT_interface_info": {"ATTACKING_INTERFACE": CONFIG.att_interface},
            "STA_info": {"TARGETED_STA_MAC_ADDRESS": CONFIG.targeted_STA},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            self.assertEqual(load_config(path), CONFIG)

    def test_invalid_configuration_reports_the_problem(self):
        cases = (
            (b"\xff", "expected UTF-8"),
            (b"{", "config.json:1:2"),
            (b"[]", "expected a JSON object"),
            (b"{}", "missing section AP_info"),
            (b'{"AP_info":[]}', "AP_info must be a JSON object"),
            (b'{"AP_info":{}}', "missing field AP_info.AP_MAC_ADDRESS"),
            (b'{"AP_info":{"AP_MAC_ADDRESS":42}}', "AP_info.AP_MAC_ADDRESS must be a string"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for content, diagnostic in cases:
                with self.subTest(content=content):
                    path.write_bytes(content)
                    with self.assertRaises(ConfigError) as error:
                        load_config(path)
                    self.assertIn(diagnostic, str(error.exception))

    def test_both_entry_points_report_a_missing_default_config(self):
        with tempfile.TemporaryDirectory() as directory:
            for script in ("fuzz.py", "mage.py"):
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, "-B", "-W", "error", str(ROOT / script)],
                        cwd=directory, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("Configuration error: src/config.json:", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_help_runs_without_a_configuration_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-B", "-W", "error", str(ROOT / "fuzz.py"), "--help"],
                cwd=directory, capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("--check-config", result.stdout)

    def test_check_config_exits_before_the_interactive_menu(self):
        command = [sys.executable, "-B", "-W", "error", str(ROOT / "fuzz.py"), "--check-config"]
        data = {
            "AP_info": {"AP_MAC_ADDRESS": CONFIG.targeted_AP, "AP_SSID": CONFIG.real_ap_ssid},
            "ATT_interface_info": {"ATTACKING_INTERFACE": CONFIG.att_interface},
            "STA_info": {"TARGETED_STA_MAC_ADDRESS": CONFIG.targeted_STA},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "src" / "config.json"
            path.parent.mkdir()
            path.write_text(json.dumps(data), encoding="utf-8")
            valid = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=10)
            path.write_text("{", encoding="utf-8")
            invalid = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=10)

        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(valid.stderr, "")
        self.assertEqual(valid.stdout, "Configuration is valid.\n")
        self.assertEqual(invalid.returncode, 2, invalid.stderr)
        self.assertEqual(invalid.stdout, "")
        self.assertIn("Configuration error: src/config.json:1:2:", invalid.stderr)
        self.assertNotIn("Traceback", invalid.stderr)


class MenuTests(unittest.TestCase):
    def setUp(self):
        # Fail immediately if invalid input reaches a monitor or frame handler.
        dependencies = {
            "Mngmt_frames.Beacon": "Beacon",
            "Mngmt_frames.AssoReq": "AssoReq",
            "Mngmt_frames.AssoResp": "AssoResp",
            "Mngmt_frames.Authentication": "Authentication",
            "Mngmt_frames.Probe_request": "ProbeReq",
            "Mngmt_frames.Probe_response": "Proberesp",
            "Mngmt_frames.ReassoReq": "ReassoReq",
            "Mngmt_frames.ReassoResp": "ReassoResp",
            "Connection_monitors.DeauthMonitor": "DeauthMon",
            "Connection_monitors.AlivenessCheck": "AllvCheck",
            "Ctrl_frames.ControlFrames": "ControlFrames",
            "Data_frames.DataFrames": "DataFrames",
        }
        stubs = {}
        for module_name, class_name in dependencies.items():
            module = ModuleType(module_name)
            setattr(module, class_name, Mock(side_effect=AssertionError(class_name)))
            stubs[module_name] = module

        for patcher in (
            patch.dict(sys.modules, stubs),
            patch("fuzzer_init.load_config", return_value=CONFIG),
            patch("pathlib.Path.read_text", return_value=json.dumps({
                "AP_info": {"AP_SSID": CONFIG.real_ap_ssid, "AP_MAC_ADDRESS": CONFIG.targeted_AP, "AP_CHANNEL": "6"},
                "STA_info": {"TARGETED_STA_MAC_ADDRESS": CONFIG.targeted_STA, "TARGETED_STA_IP_ADDRESS": "192.0.2.5"},
            })),
            patch("subprocess.call"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    numeric_prompts = (
        ((), 6),
        (("1", "standard"), 8),
        (("1", "random", "1"), 2),
        (("1", "random", "3"), 2),
        (("1", "random", "5"), 2),
        (("1", "random", "7"), 2),
        (("3", "standard"), 2),
        (("3", "standard", "1"), 12),
        (("3", "standard", "1", "3"), 9),
        (("4", "standard"), 2),
        (("4", "standard", "1"), 16),
    )

    def test_existing_test_families_keep_their_positions(self):
        self.assertEqual(MAIN_OPTIONS[:5], (
            'Management frames', 'SAE exchange (advanced)', 'Control frames',
            'Data frames (beta)', 'DoS replay module (advanced)',
        ))
        self.assertEqual(len(MAIN_OPTIONS), 6)

    def test_main_menu_has_no_duplicate_heartbeat_option(self):
        with patch("builtins.input", side_effect=("6", "q")), patch(
            "sequence_mode.run_observer_mode", return_value=0,
        ) as observer:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(fuzz.main([]), 0)
        observer.assert_called_once_with()
        self.assertIn("Sequence mode (beta): observe selected link", output.getvalue())
        self.assertNotIn("Heartbeat session: choose any frame family", output.getvalue())

    def test_saved_target_menu_is_first_when_interactive(self):
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", side_effect=("1", "q")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(fuzz.main([]), 0)
        self.assertLess(output.getvalue().index("Saved target:"), output.getvalue().index("Management frames"))
        self.assertLess(output.getvalue().index("Test family"), output.getvalue().index("Sequence mode (beta)"))

    def test_back_from_mode_returns_to_test_menu(self):
        with patch("builtins.input", side_effect=("1", "b", "q")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(fuzz.main([]), 0)
        self.assertEqual(output.getvalue().count("Test family"), 2)

    def test_back_from_frame_subtype_returns_to_mutation_mode(self):
        with patch("builtins.input", side_effect=("1", "1", "b", "2", "q")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(fuzz.main([]), 0)
        self.assertEqual(output.getvalue().count("Mutation mode"), 2)

    def test_back_from_test_menu_returns_to_target_selection(self):
        with patch("sys.stdin.isatty", return_value=True), patch("terminal_ui._width", return_value=72), patch(
            "builtins.input", side_effect=("1", "b", "q"),
        ):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(fuzz.main([]), 0)
        self.assertEqual(output.getvalue().count("Saved target:"), 2)
        self.assertIn("F U Z Z", output.getvalue())

    def test_heartbeat_setup_routes_each_frame_family_to_heartbeat_runner(self):
        saved = {"MONITOR_info": {"MODE": "heartbeat_beta"}}
        for choice, family in (("1", 1), ("3", 2), ("4", 3)):
            with self.subTest(choice=choice), patch("builtins.input", return_value=choice), patch(
                "pathlib.Path.read_text", return_value=json.dumps(saved),
            ), patch("beta_fuzzer.run_beta_menu", return_value=0) as beta:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(fuzz.main([]), 0)
            beta.assert_called_once_with(CONFIG.targeted_AP, CONFIG.targeted_STA,
                                         CONFIG.att_interface, CONFIG.real_ap_ssid, family=family)

    def test_invalid_menu_inputs_explain_the_error_before_quit(self):
        for prefix, last_choice in self.numeric_prompts:
            cases = (
                ("bad", "Only integer inputs accepted"),
                ("0", "No such choice"),
                (str(last_choice + 1), "No such choice"),
            )
            for response, diagnostic in cases:
                inputs = (*prefix, response, "q")
                with self.subTest(inputs=inputs), patch("builtins.input", side_effect=inputs):
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(fuzz.main([]), 0)
                    self.assertIn(diagnostic, output.getvalue())

    def test_keyboard_interrupt_propagates_from_all_prompts(self):
        prefixes = [prefix for prefix, _ in self.numeric_prompts]
        prefixes.extend((menu,) for menu in ("1", "3", "4"))
        for prefix in prefixes:
            with self.subTest(prefix=prefix):
                with patch("builtins.input", side_effect=(*prefix, KeyboardInterrupt)):
                    with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
                        fuzz.main([])

    def test_parser_accepts_first_and_last_choices(self):
        for response, expected in ((" 1 ", 1), ("16", 16)):
            with self.subTest(response=response), patch("builtins.input", return_value=response):
                self.assertEqual(read_menu_choice("Pick: ", 16), expected)

    def test_invalid_menu_number_prompts_again(self):
        with patch("builtins.input", side_effect=("99", "2")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(read_menu_choice("Pick: ", 3), 2)
        self.assertIn("No such choice", output.getvalue())

    def test_root_menu_does_not_offer_back_without_a_previous_screen(self):
        with patch("builtins.input", side_effect=("b", "q")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(MenuQuit):
                    read_menu_choice("Pick: ", 2, allow_back=False)
        self.assertIn("no previous menu", output.getvalue())


    def test_mode_errors_are_shown_before_quitting(self):
        for menu in ("1", "3", "4"):
            for response in ("unsupported",):
                with self.subTest(menu=menu, response=response):
                    with patch("builtins.input", side_effect=(menu, response, "q")):
                        with contextlib.redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(fuzz.main([]), 0)
                    self.assertIn("No such mode", output.getvalue())

    def test_modes_are_case_insensitive_and_ignore_surrounding_whitespace(self):
        for response, expected in ((" STANDARD ", "standard"), (" RaNdOm ", "random"),
                                   ("", "standard"), ("1", "standard"), ("2", "random")):
            with self.subTest(response=response), patch("builtins.input", return_value=response):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(read_mode(), expected)

    def test_closed_input_returns_status_two_from_all_prompts(self):
        prefixes = [prefix for prefix, _ in self.numeric_prompts]
        prefixes.extend((menu,) for menu in ("1", "3", "4"))
        for prefix in prefixes:
            with self.subTest(prefix=prefix):
                with patch("builtins.input", side_effect=(*prefix, EOFError)):
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(fuzz.main([]), 2)
                self.assertIn("No input received", output.getvalue())


class RenderingTests(unittest.TestCase):
    def test_frame_menu_numbers_options_and_validates_the_displayed_range(self):
        for response, expected in (("2", 2), ("3", None)):
            answers = (response,) if expected is not None else (response, "q")
            with self.subTest(response=response), patch("builtins.input", side_effect=answers):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    if expected is None:
                        with self.assertRaises(MenuQuit):
                            choose_frame(("First", "Second"))
                    else:
                        self.assertEqual(choose_frame(("First", "Second")), expected)
                self.assertIn("Frame subtype", output.getvalue())
                self.assertIn("1. First", output.getvalue())
                self.assertIn("2. Second", output.getvalue())

    def test_clear_screen_only_emits_control_codes_for_an_interactive_terminal(self):
        cases = (
            (False, "xterm", ""),
            (True, "dumb", ""),
            (True, "xterm", "\x1b[2J\x1b[H"),
        )
        for is_terminal, terminal, expected in cases:
            with self.subTest(is_terminal=is_terminal, terminal=terminal):
                with patch.dict(os.environ, {"TERM": terminal}):
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        with patch.object(output, "isatty", return_value=is_terminal):
                            clear_screen()
                    self.assertEqual(output.getvalue(), expected)


class ArpLookupTests(unittest.TestCase):
    def test_subnet_uses_routed_interface_not_first_host_address(self):
        outputs = iter((
            '[{"dev":"eth0","src":"192.168.1.56"}]',
            '[{"addr_info":[{"local":"192.168.1.56","prefixlen":24}]}]',
        ))
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch("subprocess.check_output", side_effect=lambda *args, **kwargs: next(outputs)) as command:
            self.assertEqual(monitor.find_LAN_prefix(), IPv4Network("192.168.1.0/24"))
        self.assertEqual(command.call_args_list[0].args[0], ['ip', '-j', '-4', 'route', 'get', '1.1.1.1'])

    def test_scan_checks_later_addresses_before_reporting_missing_target(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch("Connection_monitors.AlivenessCheck.active_arp_addresses", side_effect=RuntimeError("unavailable")), patch.object(monitor, "pingg", return_value="found"), patch.object(monitor, "_lookup_arp_ipv4", side_effect=[None, None, None, "192.0.2.3"]), patch(
            "Connection_monitors.AlivenessCheck._probe_ipv4", return_value=1
        ) as probe:
            self.assertEqual(monitor.find_IP_of_STA(IPv4Network("192.0.2.0/29")), "192.0.2.3")
        self.assertEqual(probe.call_count, 3)

    def test_active_arp_finds_station_without_ping_sweep(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        monitor.lan_interface = "eth0"
        with patch.object(monitor, "_lookup_arp_ipv4", return_value=None), patch.object(monitor, "pingg", return_value="found"), patch(
            "Connection_monitors.AlivenessCheck.active_arp_addresses", return_value={"aa:bb:cc:dd:ee:ff": "192.0.2.3"}
        ) as discovery, patch("Connection_monitors.AlivenessCheck._probe_ipv4") as sweep:
            self.assertEqual(monitor.find_IP_of_STA(IPv4Network("192.0.2.0/29")), "192.0.2.3")
        discovery.assert_called_once_with("eth0", IPv4Network("192.0.2.0/29"))
        sweep.assert_not_called()

    def test_explicit_target_ip_skips_subnet_scan(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch.object(monitor, "pingg", return_value="found"), patch.object(monitor, "_lookup_arp_ipv4") as lookup:
            self.assertEqual(monitor.find_IP_of_STA(None, "192.0.2.9"), "192.0.2.9")
        lookup.assert_not_called()

    def test_unanswered_ping_does_not_claim_a_station_disconnect(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch.object(monitor, "pingg", return_value="notfound"):
            self.assertIsNone(monitor.find_IP_of_STA(None, "192.0.2.9"))

    def test_matches_only_the_mac_column_and_returns_an_ipv4_address(self):
        entries = (
            "aa:bb:cc:dd:ee:ff (192.0.2.1) at 00:11:22:33:44:55 on eth0\n"
            "? (192.0.2.2) at AA:BB:CC:DD:EE:FF [ether] on eth0\n"
        )
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch("subprocess.check_output", return_value=entries) as command:
            self.assertEqual(monitor._lookup_arp_ipv4(), "192.0.2.2")
        command.assert_called_once_with(["arp", "-a"], encoding="utf-8", errors="replace")

    def test_malformed_rows_and_nonmatching_macs_are_ignored(self):
        entries = (
            "unstructured output\n"
            "? (not-an-address) at aa:bb:cc:dd:ee:ff on eth0\n"
            "? 192.0.2.9 at aa:bb:cc:dd:ee:ff on eth0\n"
            "? (192.0.2.10) at 11:22:33:44:55:66 on eth0\n"
        )
        with patch("subprocess.check_output", return_value=entries):
            self.assertIsNone(AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")._lookup_arp_ipv4())

    def test_configured_mac_is_never_passed_to_the_command(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff; example", "fuzzing")
        with patch("subprocess.check_output", return_value="") as command:
            self.assertIsNone(monitor._lookup_arp_ipv4())
        command.assert_called_once_with(["arp", "-a"], encoding="utf-8", errors="replace")

    def test_unavailable_arp_command_returns_no_address(self):
        monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")
        with patch("subprocess.check_output", side_effect=FileNotFoundError):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(monitor._lookup_arp_ipv4())


class MonitorPingTests(unittest.TestCase):
    def setUp(self):
        self.monitor = AllvCheck("aa:bb:cc:dd:ee:ff", "fuzzing")

    def test_return_code_controls_the_reply_status(self):
        for status, expected in ((0, "found"), (1, "notfound")):
            with self.subTest(status=status):
                with patch("subprocess.call", return_value=status) as command:
                    self.assertEqual(self.monitor.pingg("192.0.2.1"), expected)
                command.assert_called_once_with(
                    ["ping", "-n", "-c", "1", "-W", "1", "192.0.2.1"],
                    stdout=subprocess.DEVNULL,
                )

    def test_launch_failure_reports_the_existing_error_status(self):
        with patch("subprocess.call", side_effect=FileNotFoundError("ping not found")):
            with self.assertLogs("Connection_monitors.AlivenessCheck", level="ERROR") as log:
                self.assertEqual(self.monitor.pingg("192.0.2.1"), "1")
        self.assertIn("ping not found", log.output[0])

    def test_invalid_address_does_not_launch_a_command(self):
        with patch("subprocess.call") as command:
            with self.assertLogs("Connection_monitors.AlivenessCheck", level="ERROR"):
                self.assertEqual(self.monitor.pingg("192.0.2.1; example"), "1")
        command.assert_not_called()


class LoggingTests(unittest.TestCase):
    def test_creates_directories_and_appends_timestamped_entries(self):
        previous_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                logs = LogFiles()
                LogFiles()
                timestamps = set()
                for category in ("mngmt", "ctrl", "data"):
                    folder = Path(getattr(logs, f"folder_path_{category}"))
                    self.assertTrue(folder.is_dir())
                    for attribute, prefix in (
                        ("is_alive_path", "Aliveness_check_"),
                        ("frames_till_disr", "frames_till_disr_"),
                    ):
                        path = Path(getattr(logs, f"{attribute}_{category}"))
                        self.assertEqual(path.parent, folder)
                        self.assertTrue(path.name.startswith(prefix))
                        timestamps.add(path.name[len(prefix):])
                        logs.logging_conn_loss("first\n", path)
                        logs.logging_conn_loss("second\n", path)
                        self.assertRegex(path.read_text(), r"\A\d\d:\d\d:\d\d: first\n\d\d:\d\d:\d\d: second\n\Z")
                self.assertEqual(len(timestamps), 1)
            finally:
                os.chdir(previous_directory)

    def test_sessions_created_in_the_same_second_use_separate_files(self):
        previous_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with patch("Logging.datetime") as clock:
                    clock.now.return_value = datetime(2026, 12, 2, 10, 30)
                    first = LogFiles()
                    second = LogFiles()

                for category in ("mngmt", "ctrl", "data"):
                    for attribute in ("is_alive_path", "frames_till_disr"):
                        with self.subTest(category=category, attribute=attribute):
                            name = f"{attribute}_{category}"
                            first_path = Path(getattr(first, name))
                            second_path = Path(getattr(second, name))
                            self.assertNotEqual(first_path, second_path)
                            first.logging_conn_loss("first session\n", first_path)
                            second.logging_conn_loss("second session\n", second_path)
                            self.assertTrue(first_path.read_text().endswith(": first session\n"))
                            self.assertTrue(second_path.read_text().endswith(": second session\n"))
                            self.assertNotIn("second session", first_path.read_text())
                            self.assertNotIn("first session", second_path.read_text())
            finally:
                os.chdir(previous_directory)


class ReportLoadingTests(unittest.TestCase):
    def test_reads_report_path_as_data_without_running_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report with spaces & notes $(example).txt"
            path.write_bytes(
                b"first 5G BURSTY\n"
                b"example DISCONNECTED\n"
                b"second BURSTY\n"
                b"third 5G\n"
                b"fourth"
            )
            with patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")):
                report = graphss(str(path))
            self.assertEqual(report.Bursty_5g, b"first 5G BURSTY\n")
            self.assertEqual(report.Bursty_24g, b"second BURSTY\n")
            self.assertEqual(report.noBursty_5g, b"third 5G\n")
            self.assertEqual(report.noBursty_24g, b"fourth\n")

    def test_missing_report_leaves_all_groups_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            report = graphss(str(Path(directory) / "missing.txt"))
        self.assertEqual(
            (report.Bursty_24g, report.noBursty_24g, report.Bursty_5g, report.noBursty_5g),
            ("", "", "", ""),
        )


class ImportTests(unittest.TestCase):
    def test_importing_cli_is_quiet(self):
        with patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            with patch("builtins.open", side_effect=AssertionError("unexpected file read")):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    module = runpy.run_path(str(ROOT / "fuzz.py"))
        self.assertEqual(output.getvalue(), "")
        self.assertTrue(callable(module["main"]))

    def test_banner_source_loads_with_warnings_as_errors(self):
        # Compile from source so cached bytecode cannot hide a syntax warning.
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error", str(ROOT / "ascii_art.py")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
