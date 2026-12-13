from cli_input import MenuBack, MenuQuit


def main(argv=None):
    skip_target = False
    while True:
        try:
            return _main_once(argv, skip_target=skip_target)
        except MenuQuit:
            return 0
        except MenuBack as back:
            skip_target = not back.to_target
            argv = []


def _main_once(argv=None, *, skip_target=False):
    import argparse
    import sys

    from fuzzer_init import ConfigError, load_config

    parser = argparse.ArgumentParser(description="WPAxFuzz interactive CLI")
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate src/config.json from the current directory and exit",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="scan and select an AP and station before opening the fuzzing menu",
    )
    args = parser.parse_args(argv)

    try:
        config = load_config()
    except ConfigError as error:
        if args.check_config or not sys.stdin.isatty():
            print(f"Configuration error: {error}", file=sys.stderr)
            return 2
        config = None

    # Exit before loading Wi-Fi dependencies for an offline config check.
    if args.check_config:
        print("Configuration is valid.")
        return 0

    if not skip_target and not args.discover and config is not None and all(config) and sys.stdin.isatty():
        from cli_menu import choose_menu
        from terminal_ui import screen, details, note
        import json
        from pathlib import Path

        try:
            saved = json.loads(Path("src/config.json").read_text(encoding="utf-8"))
            ap = saved["AP_info"]
            sta = saved["STA_info"]
            screen("Target selection", "Confirm the device and network before a test.", hero=True)
            details("Saved target:", (
                ("Network", f"{ap['AP_SSID']}  •  channel {ap.get('AP_CHANNEL', '?')}"),
                ("AP", ap["AP_MAC_ADDRESS"]),
                ("Station", sta["TARGETED_STA_MAC_ADDRESS"]),
                ("Station IP", sta.get("TARGETED_STA_IP_ADDRESS", "unknown")),
                ("Monitor", "Heartbeat" if saved.get("MONITOR_info", {}).get("MODE") == "heartbeat_beta" else "Legacy ping/deauth"),
            ))
        except (OSError, ValueError, KeyError, TypeError):
            note("Saved target details are incomplete; opening the setup wizard.", "warning")
            args.discover = True
        else:
            try:
                selection = choose_menu(
                    ("Use this target", "Run the setup wizard for a different target"),
                    "Select target: ", back=False,
                )
            except MenuBack:
                return 0
            if selection is None:
                return 2
            args.discover = selection == 2

    if args.discover or config is None or any(not value for value in config):
        if not sys.stdin.isatty():
            print("Interactive discovery requires a terminal.", file=sys.stderr)
            return 2
        from setup import main as discover_main

        status = discover_main([])
        if status:
            return status
        try:
            config = load_config()
        except ConfigError as error:
            print(f"Configuration error: {error}", file=sys.stderr)
            return 2

    targeted_AP, att_interface, targeted_STA, real_ap_ssid = config
    from cli_input import read_mode
    from cli_menu import (
        CONTROL_EXTENSION_OPTIONS,
        CONTROL_OPTIONS,
        DATA_OPTIONS,
        MAIN_OPTIONS,
        MANAGEMENT_OPTIONS,
        choose_frame_settings,
        choose_frame,
        choose_menu,
        clear_screen,
        read_direction,
        show_banner,
        show_intro,
        show_starting,
    )
    import subprocess
    from Mngmt_frames.Beacon import Beacon
    from Mngmt_frames.AssoReq import AssoReq
    from Mngmt_frames.AssoResp import AssoResp
    from Mngmt_frames.Authentication import Authentication
    from Mngmt_frames.Probe_request import ProbeReq
    from Mngmt_frames.Probe_response import Proberesp
    from Mngmt_frames.ReassoReq import ReassoReq
    from Mngmt_frames.ReassoResp import ReassoResp
    from Connection_monitors.DeauthMonitor import DeauthMon
    from Connection_monitors.AlivenessCheck import AllvCheck
    from Ctrl_frames.ControlFrames import ControlFrames
    from Data_frames.DataFrames import DataFrames
    from time import sleep
    import threading
    import settings
    import os
    import ascii_art


    import json
    from pathlib import Path
    try:
        monitor = json.loads(Path("src/config.json").read_text(encoding="utf-8")).get("MONITOR_info", {})
    except (OSError, ValueError, TypeError):
        monitor = {}
    monitor_label = "Heartbeat" if monitor.get("MODE") == "heartbeat_beta" else "Legacy ping/deauth"

    show_intro()
    from terminal_ui import details
    details("Active target", (("Network", real_ap_ssid), ("AP", targeted_AP),
                              ("Station", targeted_STA), ("Interface", att_interface),
                              ("Monitor", monitor_label)))
    try:
        choice = choose_menu(MAIN_OPTIONS, 'Test number: ', heading="Test family")
    except MenuBack:
        raise MenuBack(to_target=True)
    if choice is None:
        return 2
    if choice == 6:
        from sequence_mode import run_observer_mode
        run_observer_mode()
        raise MenuBack()
    if choice in (1, 3, 4):
        if monitor.get("MODE") == "heartbeat_beta":
            from beta_fuzzer import run_beta_menu
            return run_beta_menu(targeted_AP, targeted_STA, att_interface, real_ap_ssid,
                                 family={1: 1, 3: 2, 4: 3}[choice])
    if choice == 1:
        show_banner(ascii_art.mngmt_frames)
        while True:
            mode = read_mode()
            if mode is None:
                return 2
            try:
                selected = choose_frame_settings(1, mode)
            except MenuBack:
                continue
            if selected is None:
                return 2
            choice2, direction, _ = selected
            break

        # Validate the frame choice before starting background monitors.
        Aliveness = AllvCheck(targeted_STA, 'fuzzing')
        Aliveness.start()
        while not settings.retrieving_IP:
            if settings.IP_not_alive:
                os._exit(0)
        sleep(10)
        clear_screen()
        Deauth_monitor = DeauthMon(targeted_AP, targeted_STA, att_interface)
        Deauth_monitor.start()
        if choice2 == 1:
            fuzz_beacons = Beacon(mode, "beacon", targeted_STA, targeted_AP, att_interface, real_ap_ssid, direction)
            show_starting(ascii_art.beacon)
            sleep(5)
            fuzz_beacons.fuzz_beacon()
        elif choice2 == 2:
            fuzz_probe_reqs = ProbeReq(mode, "probe request", targeted_AP, targeted_STA, att_interface, real_ap_ssid)
            show_starting(ascii_art.probe_req)
            sleep(5)
            fuzz_probe_reqs.fuzz_probe_req()
        elif choice2 == 3:
            fuzz_probe_resp = Proberesp(mode, "probe response", targeted_STA, targeted_AP, att_interface, real_ap_ssid, direction)
            show_starting(ascii_art.probe_resp)
            sleep(5)
            fuzz_probe_resp.fuzz_probe_resp()
        elif choice2 == 4:
            fuzz_asso_reqs = AssoReq(mode, "association request", targeted_AP, targeted_STA, att_interface, real_ap_ssid)
            show_starting(ascii_art.asso_req)
            sleep(5)
            fuzz_asso_reqs.fuzz_asso_req()
        elif choice2 == 5:
            fuzz_asso_resp = AssoResp(mode, "association response", targeted_STA, targeted_AP, att_interface, direction)
            show_starting(ascii_art.asso_resp)
            sleep(5)
            fuzz_asso_resp.fuzz_asso_resp()
        elif choice2 == 6:
            fuzz_reasso_reqs = ReassoReq(mode, "reassociation request", targeted_AP, targeted_STA, att_interface, real_ap_ssid)
            show_starting(ascii_art.reasso_req)
            sleep(5)
            fuzz_reasso_reqs.fuzz_reasso_req()
        elif choice2 == 7:
            fuzz_asso_resp = ReassoResp(mode, "reassociation response", targeted_STA, targeted_AP, att_interface, direction)
            show_starting(ascii_art.reasso_resp)
            sleep(5)
            fuzz_asso_resp.fuzz_reasso_resp()
        elif choice2 == 8:
            fuzz_auth = Authentication(mode, "authentication", targeted_AP, targeted_STA, att_interface)
            show_starting(ascii_art.auth)
            sleep(5)
            fuzz_auth.fuzz_auth()
    elif choice == 2:
        clear_screen()
        subprocess.call(['sudo python3 dos-sae.py'], shell=True)
    elif choice == 3:
        show_banner(ascii_art.control_frames)
        while True:
            mode = read_mode()
            if mode is None:
                return 2
            try:
                selected = choose_frame_settings(2, mode)
            except MenuBack:
                continue
            if selected is None:
                return 2
            choice2, direction, frame_extension = selected
            break

        Aliveness = AllvCheck(targeted_STA, 'fuzzing')
        Aliveness.start()
        while not settings.retrieving_IP:
            if settings.IP_not_alive:
                os._exit(0)
        sleep(10)
        clear_screen()
        if direction == 1:
            fuzz_ctrl = ControlFrames(targeted_STA, targeted_AP, att_interface, mode, choice2, frame_extension)
        else:
            fuzz_ctrl = ControlFrames(targeted_AP, targeted_STA, att_interface, mode, choice2, frame_extension)
        show_starting(ascii_art.control_frames)
        sleep(5)
        print(fuzz_ctrl.fuzz_ctrl_frames())
    elif choice == 4:
        show_banner(ascii_art.data_frames)
        while True:
            mode = read_mode()
            if mode is None:
                return 2
            try:
                selected = choose_frame_settings(3, mode)
            except MenuBack:
                continue
            if selected is None:
                return 2
            choice2, direction, _ = selected
            break

        Aliveness = AllvCheck(targeted_STA, 'fuzzing')
        Aliveness.start()
        while not settings.retrieving_IP:
            if settings.IP_not_alive:
                os._exit(0)
        sleep(10)
        clear_screen()
        if direction == 1:
            fuzz_data = DataFrames(targeted_STA, targeted_AP, att_interface, mode, choice2, True)
        else:
            fuzz_data = DataFrames(targeted_AP, targeted_STA, att_interface, mode, choice2, False)
        show_starting(ascii_art.data_frames)
        sleep(5)
        print(fuzz_data.fuzz_data_frames())
    elif choice == 5:
        clear_screen()
        subprocess.call(['sudo python3 mage.py'], shell=True)


if __name__ == "__main__":
    raise SystemExit(main())
