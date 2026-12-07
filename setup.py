"""Interactive configuration for a Linux monitor-mode Wi-Fi interface."""

import argparse
from getpass import getpass
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess

from network_discovery import active_arp_addresses, arp_addresses, ping_subnet_addresses, scan, scan_stations_tshark
from terminal_ui import screen, section, details, note, options as render_options


CONFIG_PATH = Path("src/config.json")
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def ask(prompt, default=""):
    hint = f" (Enter = {default})" if default else ""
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
    render_options([label(item) for item in items], back=False)
    while True:
        answer = ask("Select a number")
        if answer.isdigit() and 1 <= int(answer) <= len(items):
            return items[int(answer) - 1]
        print("Choose one of the displayed numbers.")


def configure_heartbeat(target_ip):
    from beta_fuzzer import HeartbeatServer, local_ipv4_for_target

    screen("Heartbeat setup", "Open the page on the selected station and leave it visible.")
    while True:
        value = ask("Heartbeat server port", "8765")
        if value.isdigit() and 1024 <= int(value) <= 65535:
            port = int(value)
            break
        print("Enter a port from 1024 to 65535.")
    server = HeartbeatServer(target_ip, port)
    try:
        server.start()
        url = f"http://{local_ipv4_for_target(target_ip)}:{port}/"
        details("Connection check", (("Station IP", target_ip), ("Open on station", url)))
        note("Keep this page visible while fuzzing; it sends one heartbeat each second.")
        while True:
            input("After the heartbeat page is open on the STA, press Enter to verify it: ")
            if server.baseline(timeout=20):
                print("Heartbeat verified. Keep the page open; it will reconnect when fuzzing starts.")
                return {"MODE": "heartbeat_beta", "PORT": port, "TOKEN": server.token}
            print("No steady heartbeat arrived from the selected STA IP.")
            if ask("Retry heartbeat verification? (Y/n)", "Y").lower() != "y":
                return None
    except (OSError, ValueError, KeyError, IndexError, subprocess.CalledProcessError) as error:
        print(f"Could not configure heartbeat: {error}")
        return None
    finally:
        server.stop()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Configure WPAxFuzz")
    parser.add_argument("--manual", action="store_true", help="skip radio discovery")
    parser.add_argument("--interface", help="monitor-mode interface (detected automatically when omitted)")
    parser.add_argument("--seconds", type=int, default=30, help="total scan duration")
    parser.add_argument(
        "--channels", help="optional comma-separated channels to scan",
    )
    args = parser.parse_args(argv)
    screen("Target setup", "Discover an AP, select its station, then configure monitoring.", hero=True)
    if args.seconds < 1 or args.seconds > 300:
        parser.error("--seconds must be between 1 and 300")
    try:
        channels = [int(value) for value in args.channels.split(",")] if args.channels else None
        if channels is not None and (not channels or any(value < 1 or value > 196 for value in channels)):
            raise ValueError
    except ValueError:
        parser.error("--channels must be a comma-separated list of channel numbers")

    iface = args.interface
    if not iface:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True, check=False)
        interfaces = []
        current = None
        for line in result.stdout.splitlines():
            match = re.match(r"\s*Interface\s+(\S+)", line)
            if match:
                current = match.group(1)
            elif current and line.strip() == "type monitor":
                interfaces.append(current)
        if len(interfaces) == 1:
            iface = interfaces[0]
            print(f"Using monitor-mode interface {iface}.")
        elif interfaces:
            iface = choose(interfaces, lambda item: item)
        elif args.manual:
            iface = ask("Monitor-mode interface")
        else:
            print("No monitor-mode interface found. Connect the adapter and enable monitor mode first.")
            return 2
    if not iface:
        print("A monitor-mode interface is required.")
        return 2
    aps, stations, peers = {}, {}, {}
    if not args.manual:
        section("1 / 4  Discover nearby networks")
        print("Pinging the local IPv4 subnet to discover device addresses...")
        try:
            peers = ping_subnet_addresses()
            print(f"Learned {len(peers)} IP/MAC mapping(s) from the neighbor table.")
        except RuntimeError as error:
            print(f"Ping sweep unavailable: {error}. Continuing with Wi-Fi discovery.")
        try:
            print(f"Scanning nearby APs for {args.seconds} seconds...")
            aps, stations = scan(iface, args.seconds, ",".join(map(str, channels)) if channels else None)
        except (OSError, RuntimeError) as error:
            print(f"Radio scan failed: {error}. No target configuration was saved.")
            return 2
        if not aps:
            print("No access points found. No target configuration was saved; try a longer scan.")
            return 2

    if args.manual:
        section("2 / 4  Enter the access point")
        ap_mac = ask_mac("AP MAC")
        ssid = ask("AP SSID")
        channel_default = ""
    else:
        section("2 / 4  Choose an access point", "Select a network you control.")
        ap = choose(sorted(aps.items()), lambda item: f"{item[1][0] or '<hidden>'}  {item[0]}  channel {item[1][1] or '?'}")
        ap_mac = ap[0]
        ssid = ap[1][0] or ask("AP SSID (hidden network)")
        channel_default = ap[1][1]
    if not ssid:
        print("An AP SSID is required. No target configuration was saved.")
        return 2
    while True:
        channel = ask("AP channel", str(channel_default))
        if channel.isdigit() and 1 <= int(channel) <= 196:
            break
        print("Enter a channel number from 1 to 196.")

    if not args.manual:
        try:
            radios = {mac: ch for mac, (name, ch) in aps.items() if name == ssid and ch}
            radios[ap_mac] = int(channel)
            print(f"This network has {len(radios)} observed AP radio(s). Watching each channel for {args.seconds} seconds...")
            for radio_channel in sorted(set(radios.values())):
                print(f"Watching channel {radio_channel}...")
                channel_stations = scan_stations_tshark(iface, args.seconds, radio_channel)
                stations.update(channel_stations)
        except (OSError, RuntimeError) as error:
            print(f"Station scan failed: {error}. No target configuration was saved.")
            return 2

    associated = sorted(mac for mac, bssid in stations.items() if bssid in radios) if not args.manual else []
    if args.manual:
        sta_mac = ask_mac("Target station MAC")
    else:
        if not associated:
            print("No stations associated with this AP were observed. No target configuration was saved; try a longer scan.")
            return 2
        print("Checking local IPv4 addresses with ARP...")
        peers.update(arp_addresses())
        try:
            peers.update(active_arp_addresses())
        except RuntimeError as error:
            print(f"Active ARP discovery unavailable: {error}")
        section("3 / 4  Choose a station", "Select the device you will observe during fuzzing.")
        sta_mac = choose(associated, lambda mac: f"{mac}  {peers.get(mac, 'IP unknown')}  AP {stations[mac]}  channel {radios[stations[mac]]}")
        ap_mac = stations[sta_mac]
        channel = str(radios[ap_mac])
    if args.manual:
        peers = arp_addresses()
    ip_default = peers.get(sta_mac, "")
    address_owner = {address: mac for mac, address in peers.items()}
    while True:
        target_ip = ask("Target station IPv4", ip_default)
        if not target_ip:
            print("No IPv4 address was found for this station. Enter its IP from the device or router, or press Ctrl+C to cancel.")
            continue
        try:
            target_ip = str(IPv4Address(target_ip))
        except ValueError:
            print("Enter an IPv4 address such as 192.168.1.25.")
            continue
        owner = address_owner.get(target_ip)
        if owner and owner != sta_mac:
            print(f"ARP identifies {target_ip} as a different MAC ({owner}); choose the selected station's IP.")
            continue
        if not owner and ask("ARP cannot confirm this IP belongs to the selected STA. Use it anyway? (y/N)", "N").lower() != "y":
            continue
        break

    config = {
        "AP_info": {"AP_MAC_ADDRESS": ap_mac, "AP_SSID": ssid, "AP_CHANNEL": channel,
                    "AP_MAC_DIFFERENT_FREQUENCY": "00", "CHANNEL_DIFFERENT_FREQUENCY": "00", "PASSWORD": ""},
        "STA_info": {"TARGETED_STA_MAC_ADDRESS": sta_mac, "TARGETED_STA_IP_ADDRESS": target_ip},
        "ATT_interface_info": {"ATTACKING_INTERFACE": iface, "MONITORING_INTERFACE": "00"},
    }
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
        password = getpass("AP password (press Enter to skip): ")
        if password:
            config["AP_info"]["PASSWORD"] = password
    result = subprocess.run(["iw", "dev", iface, "set", "channel", channel], capture_output=True, text=True, check=False)
    if result.returncode:
        if not args.manual:
            print(f"Could not set {iface} to channel {channel}: {result.stderr.strip()}. No target configuration was saved.")
            return 2
        print(f"Could not set {iface} to channel {channel}: {result.stderr.strip()}. Manual values will be saved.")
    section("4 / 4  Configure monitoring")
    details("Selected target", (("Network", f"{ssid} • channel {channel}"), ("AP", ap_mac),
                                ("Station", sta_mac), ("Station IP", target_ip), ("Interface", iface)))
    if ask("Configure heartbeat monitoring for this target? (Y/n)", "Y").lower() == "y":
        monitoring = configure_heartbeat(target_ip)
        if monitoring is None:
            print("Heartbeat setup was not verified. No target configuration was saved.")
            return 2
        config["MONITOR_info"] = monitoring
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {CONFIG_PATH}." + (f" {iface} is set to channel {channel}." if not result.returncode else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
