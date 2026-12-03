"""Interactive configuration for a Linux monitor-mode Wi-Fi interface."""

import argparse
from getpass import getpass
import json
from pathlib import Path
import re
import subprocess


CONFIG_PATH = Path("src/config.json")
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def ask(prompt, default=""):
    value = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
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


def scan(interface, timeout, channels):
    from scapy.all import Dot11, Dot11Beacon, Dot11Elt, sniff

    aps = {}
    stations = set()

    def observe(packet):
        if not packet.haslayer(Dot11):
            return
        dot11 = packet[Dot11]
        if packet.haslayer(Dot11Beacon) and dot11.addr2:
            ssid = ""
            channel = None
            elt = packet.getlayer(Dot11Elt)
            while elt is not None and isinstance(elt, Dot11Elt):
                if elt.ID == 0:
                    ssid = bytes(elt.info).decode("utf-8", "replace")
                elif elt.ID == 3 and elt.info:
                    channel = int(elt.info[0])
                elt = elt.payload.getlayer(Dot11Elt)
            aps[dot11.addr2.lower()] = (ssid, channel)
        if dot11.type == 2:
            for address in (dot11.addr1, dot11.addr2):
                if address and MAC.fullmatch(address):
                    stations.add(address.lower())

    for channel in channels:
        result = subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(channel)],
            capture_output=True, text=True, check=False,
        )
        if result.returncode:
            print(f"Skipping channel {channel}: {result.stderr.strip()}")
            continue
        print(f"Listening on {interface}, channel {channel}, for {timeout} seconds...")
        sniff(iface=interface, prn=observe, timeout=timeout, store=False)
    return aps, stations


def main(argv=None):
    parser = argparse.ArgumentParser(description="Configure WPAxFuzz")
    parser.add_argument("--manual", action="store_true", help="skip radio discovery")
    parser.add_argument("--seconds", type=int, default=2, help="seconds per channel")
    parser.add_argument(
        "--channels", default="1,2,3,4,5,6,7,8,9,10,11,12,13,36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,149,153,157,161,165",
        help="comma-separated channels to scan",
    )
    args = parser.parse_args(argv)
    if args.seconds < 1 or args.seconds > 300:
        parser.error("--seconds must be between 1 and 300")
    try:
        channels = [int(value) for value in args.channels.split(",")]
        if not channels or any(value < 1 or value > 196 for value in channels):
            raise ValueError
    except ValueError:
        parser.error("--channels must be a comma-separated list of channel numbers")

    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        config = {}
    for section in ("AP_info", "STA_info", "ATT_interface_info"):
        config.setdefault(section, {})

    iface = ask("Monitor-mode interface", config["ATT_interface_info"].get("ATTACKING_INTERFACE", ""))
    if not iface:
        print("An interface is required.")
        return 2
    aps, stations = {}, set()
    if not args.manual:
        try:
            aps, stations = scan(iface, args.seconds, channels)
        except (OSError, RuntimeError) as error:
            print(f"Radio scan failed: {error}. Continue with manual entry.")

    ap = choose(sorted(aps.items()), lambda item: f"{item[0]}  {item[1][0] or '<hidden>'}  channel {item[1][1] or '?'}")
    ap_mac = ap[0] if ap else ask_mac("AP MAC", config["AP_info"].get("AP_MAC_ADDRESS", ""))
    ssid = ap[1][0] if ap and ap[1][0] else ask("AP SSID", config["AP_info"].get("AP_SSID", ""))
    channel_default = ap[1][1] if ap else config["AP_info"].get("AP_CHANNEL", "")
    while True:
        channel = ask("AP channel", str(channel_default))
        if channel.isdigit() and 1 <= int(channel) <= 196:
            break
        print("Enter a channel number from 1 to 196.")

    candidates = sorted(stations - set(aps) - {ap_mac})
    sta = choose(candidates, lambda item: item)
    sta_mac = sta or ask_mac("Target station MAC", config["STA_info"].get("TARGETED_STA_MAC_ADDRESS", ""))

    config["AP_info"].update(AP_MAC_ADDRESS=ap_mac, AP_SSID=ssid, AP_CHANNEL=channel)
    config["STA_info"]["TARGETED_STA_MAC_ADDRESS"] = sta_mac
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
    print(f"Saved {CONFIG_PATH}. Set {iface} to channel {channel} before fuzzing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
