"""Interactive configuration for a Linux monitor-mode Wi-Fi interface."""

import argparse
from getpass import getpass
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess

from network_discovery import arp_addresses, scan


CONFIG_PATH = Path("src/config.json")
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def ask(prompt, default=""):
    hint = f" [{default}; press Enter to use]" if default else ""
    value = input(f"{prompt}{hint}: ").strip()
    return value or default


def ask_mac(prompt, default=""):
    while True:
        value = ask(prompt, default).lower()
        if MAC.fullmatch(value):
            return value
        print("Enter a MAC address such as aa:bb:cc:dd:ee:ff.")


def choose(items, label):
    if not items:
        return None
    for index, item in enumerate(items, 1):
        print(f"  {index}. {label(item)}")
    while True:
        answer = ask("Select a number, or press Enter for manual entry")
        if not answer:
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(items):
            return items[int(answer) - 1]
        print("Choose one of the displayed numbers.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Configure WPAxFuzz")
    parser.add_argument("--manual", action="store_true", help="skip radio discovery")
    parser.add_argument("--seconds", type=int, default=30, help="total scan duration")
    parser.add_argument(
        "--channels", help="optional comma-separated channels to scan",
    )
    args = parser.parse_args(argv)
    if args.seconds < 1 or args.seconds > 300:
        parser.error("--seconds must be between 1 and 300")
    try:
        channels = [int(value) for value in args.channels.split(",")] if args.channels else None
        if channels is not None and (not channels or any(value < 1 or value > 196 for value in channels)):
            raise ValueError
    except ValueError:
        parser.error("--channels must be a comma-separated list of channel numbers")

    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        config = {}
    for section in ("AP_info", "STA_info", "ATT_interface_info"):
        config.setdefault(section, {})

    iface = ask("Monitor-mode interface", config["ATT_interface_info"].get("ATTACKING_INTERFACE") or "wlan0")
    if not iface:
        print("An interface is required.")
        return 2
    aps, stations = {}, {}
    if not args.manual:
        try:
            print(f"Scanning nearby APs for {args.seconds} seconds...")
            aps, stations = scan(iface, args.seconds, ",".join(map(str, channels)) if channels else None)
        except (OSError, RuntimeError) as error:
            print(f"Radio scan failed: {error}. Continue with manual entry.")

    print("\nAccess points observed:")
    ap = choose(sorted(aps.items()), lambda item: f"{item[1][0] or '<hidden>'}  {item[0]}  channel {item[1][1] or '?'}")
    ap_mac = ap[0] if ap else ask_mac("AP MAC", config["AP_info"].get("AP_MAC_ADDRESS", ""))
    ssid = ap[1][0] if ap and ap[1][0] else ask("AP SSID", config["AP_info"].get("AP_SSID", ""))
    channel_default = ap[1][1] if ap else config["AP_info"].get("AP_CHANNEL", "")
    while True:
        channel = ask("AP channel", str(channel_default))
        if channel.isdigit() and 1 <= int(channel) <= 196:
            break
        print("Enter a channel number from 1 to 196.")

    if not args.manual and ap:
        try:
            print(f"Watching channel {channel} for associated stations for {args.seconds} seconds...")
            _, channel_stations = scan(iface, args.seconds, channel)
            stations.update(channel_stations)
        except (OSError, RuntimeError) as error:
            print(f"Station scan failed: {error}. Continue with available observations.")

    peers = arp_addresses()
    associated = sorted(mac for mac, bssid in stations.items() if bssid == ap_mac)
    other_peers = sorted(set(peers) - set(associated) - set(aps) - {ap_mac})
    candidates = [(mac, True) for mac in associated] + [(mac, False) for mac in other_peers]
    print("\nStations associated with the selected AP, then learned ARP peers:")
    sta = choose(candidates, lambda item: f"{item[0]}  {peers.get(item[0], 'IP unknown')}  " + ("associated" if item[1] else "ARP only; association unconfirmed"))
    sta_mac = sta[0] if sta else ask_mac("Target station MAC", config["STA_info"].get("TARGETED_STA_MAC_ADDRESS", ""))
    previous_ip = config["STA_info"].get("TARGETED_STA_IP_ADDRESS", "") if sta_mac == config["STA_info"].get("TARGETED_STA_MAC_ADDRESS") else ""
    ip_default = peers.get(sta_mac, previous_ip)
    while True:
        target_ip = ask("Target station IPv4 (optional; type - to clear)", ip_default)
        if target_ip == "-":
            target_ip = ""
        if not target_ip:
            break
        try:
            target_ip = str(IPv4Address(target_ip))
            break
        except ValueError:
            print("Enter an IPv4 address such as 192.168.1.25, or press Enter to skip.")

    config["AP_info"].update(AP_MAC_ADDRESS=ap_mac, AP_SSID=ssid, AP_CHANNEL=channel)
    config["STA_info"]["TARGETED_STA_MAC_ADDRESS"] = sta_mac
    config["STA_info"]["TARGETED_STA_IP_ADDRESS"] = target_ip
    config["ATT_interface_info"]["ATTACKING_INTERFACE"] = iface
    config["AP_info"].setdefault("AP_MAC_DIFFERENT_FREQUENCY", "00")
    config["AP_info"].setdefault("CHANNEL_DIFFERENT_FREQUENCY", "00")
    config["AP_info"].setdefault("PASSWORD", "")
    config["ATT_interface_info"].setdefault("MONITORING_INTERFACE", "00")
    if ask("Configure optional SAE settings now? (y/N)", "N").lower() == "y":
        config["ATT_interface_info"]["MONITORING_INTERFACE"] = ask(
            "Monitoring interface (00 to skip)",
            config["ATT_interface_info"]["MONITORING_INTERFACE"],
        )
        config["AP_info"]["AP_MAC_DIFFERENT_FREQUENCY"] = ask(
            "AP MAC on other frequency (00 to skip)",
            config["AP_info"]["AP_MAC_DIFFERENT_FREQUENCY"],
        )
        config["AP_info"]["CHANNEL_DIFFERENT_FREQUENCY"] = ask(
            "Other channel (00 to skip)",
            config["AP_info"]["CHANNEL_DIFFERENT_FREQUENCY"],
        )
        password = getpass("AP password (press Enter to keep current): ")
        if password:
            config["AP_info"]["PASSWORD"] = password
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    result = subprocess.run(["iw", "dev", iface, "set", "channel", channel], capture_output=True, text=True, check=False)
    if result.returncode:
        print(f"Saved {CONFIG_PATH}. Set {iface} to channel {channel} before fuzzing: {result.stderr.strip()}")
    else:
        print(f"Saved {CONFIG_PATH}; {iface} is set to channel {channel}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
