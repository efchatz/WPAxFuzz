"""Read passive Wi-Fi observations and actively discover LAN IPv4 peers."""

import csv
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
ARP_ROW = re.compile(r"\(([^)]+)\)\s+at\s+((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})")


def parse_airodump_csv(path):
    aps, stations = {}, {}
    section = None
    with Path(path).open(encoding="utf-8", errors="replace", newline="") as source:
        for row in csv.reader(source):
            fields = [value.strip() for value in row]
            if not fields or not any(fields):
                continue
            if fields[0] == "BSSID":
                section = "ap"
                continue
            if fields[0] == "Station MAC":
                section = "station"
                continue
            if section == "ap" and len(fields) > 13 and MAC.fullmatch(fields[0]):
                if fields[3].isdigit():
                    aps[fields[0].lower()] = (fields[13], int(fields[3]))
            elif section == "station" and len(fields) > 5 and MAC.fullmatch(fields[0]):
                if MAC.fullmatch(fields[5]):
                    stations[fields[0].lower()] = fields[5].lower()
    return aps, stations


def scan(interface, seconds, channels=None):
    with TemporaryDirectory(prefix="wpaxfuzz-scan-") as directory:
        prefix = Path(directory) / "capture"
        command = ["airodump-ng", "--background", "1", "--output-format", "csv", "--write-interval", "1"]
        if channels:
            command += ["--channel", channels]
        else:
            command += ["--band", "abg"]
        command += ["--write", str(prefix), interface]
        error_path = Path(directory) / "airodump.err"
        with error_path.open("w", encoding="utf-8") as errors:
            try:
                process = subprocess.Popen(
                    command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors,
                )
            except OSError as error:
                raise RuntimeError(f"cannot start airodump-ng: {error}") from error
            try:
                status = process.wait(timeout=seconds)
                if status:
                    errors.flush()
                    detail = error_path.read_text(encoding="utf-8", errors="replace").strip()[-500:]
                    raise RuntimeError(f"airodump-ng exited with status {status}: {detail or 'no error output'}")
            except subprocess.TimeoutExpired:
                pass
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        csv_path = prefix.with_name(prefix.name + "-01.csv")
        if not csv_path.exists():
            raise RuntimeError("airodump-ng did not produce a CSV scan")
        return parse_airodump_csv(csv_path)


def parse_tshark_stations(path, channel=None):
    """Use 802.11 transmitter/receiver addresses, not Ethernet payload addresses."""
    stations = {}
    with Path(path).open(encoding="utf-8", errors="replace") as source:
        for line in source:
            fields = line.rstrip("\r\n").split("\t")
            if len(fields) != 4:
                continue
            bssid, observed_channel, transmitter, receiver = (field.lower() for field in fields)
            if not MAC.fullmatch(bssid):
                continue
            if channel is not None and observed_channel and observed_channel != str(channel):
                continue
            if transmitter == bssid and MAC.fullmatch(receiver):
                station = receiver
            elif receiver == bssid and MAC.fullmatch(transmitter):
                station = transmitter
            else:
                continue
            # The low bit of the first octet marks group/broadcast addresses.
            if station == bssid or int(station[:2], 16) & 1:
                continue
            stations[station] = bssid
    return stations


def scan_stations_tshark(interface, seconds, channel):
    """Capture station-to-AP and AP-to-station frames on one channel."""
    selected = subprocess.run(
        ["iw", "dev", interface, "set", "channel", str(channel)],
        capture_output=True, text=True, check=False,
    )
    if selected.returncode:
        raise RuntimeError(f"cannot set {interface} to channel {channel}: {selected.stderr.strip()}")
    with TemporaryDirectory(prefix="wpaxfuzz-tshark-") as directory:
        output = Path(directory) / "frames.tsv"
        command = [
            "tshark", "-i", interface, "-a", f"duration:{seconds}", "-n", "-T", "fields",
            "-e", "wlan.bssid", "-e", "wlan_radio.channel", "-e", "wlan.ta", "-e", "wlan.ra",
        ]
        try:
            with output.open("w", encoding="utf-8") as frames:
                result = subprocess.run(
                    command, stdin=subprocess.DEVNULL, stdout=frames, stderr=subprocess.PIPE,
                    text=True, timeout=seconds + 15, check=False,
                )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"cannot capture with tshark: {error}") from error
        if result.returncode:
            raise RuntimeError(f"tshark exited with status {result.returncode}: {result.stderr.strip()[-500:]}")
        return parse_tshark_stations(output, channel)


def arp_addresses():
    """Return learned MAC-to-IPv4 mappings; ARP is not an active scan."""
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, check=False)
    except OSError:
        return {}
    peers = {}
    for address, mac in ARP_ROW.findall(result.stdout):
        try:
            peers[mac.lower()] = str(IPv4Address(address))
        except ValueError:
            continue
    return peers


def routed_ipv4_network():
    """Return the interface and subnet used for ordinary IPv4 LAN traffic."""
    try:
        route = json.loads(subprocess.check_output(
            ["ip", "-j", "-4", "route", "get", "1.1.1.1"], text=True,
        ))[0]
        interface = route["dev"]
        source = route.get("prefsrc") or route["src"]
        addresses = json.loads(subprocess.check_output(
            ["ip", "-j", "-4", "addr", "show", "dev", interface], text=True,
        ))[0]["addr_info"]
        address = next(item for item in addresses if item.get("local") == source)
        return interface, IPv4Network(f"{source}/{address['prefixlen']}", strict=False)
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, IndexError, StopIteration, TypeError) as error:
        raise RuntimeError("cannot determine the routed IPv4 subnet") from error


def ping_subnet_addresses(interface=None, network=None):
    """Ping each usable local IPv4 address, then read the ARP entries this creates."""
    if interface is None or network is None:
        interface, network = routed_ipv4_network()
    network = IPv4Network(network, strict=False)
    if network.num_addresses > 256:
        raise RuntimeError(f"{network} is too large to ping automatically")

    def probe(address):
        try:
            subprocess.run(
                ["ping", "-n", "-c", "1", "-W", "1", "-I", interface, str(address)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=3, check=False,
            )
        except subprocess.TimeoutExpired:
            pass
        except OSError as error:
            raise RuntimeError(f"cannot run ping: {error}") from error

    with ThreadPoolExecutor(max_workers=16) as workers:
        list(workers.map(probe, network.hosts()))
    return arp_addresses()


def active_arp_addresses(interface=None, network=None):
    """Probe a bounded local subnet and return MAC-to-IPv4 replies."""
    if interface is None or network is None:
        interface, network = routed_ipv4_network()
    network = IPv4Network(network, strict=False)
    if network.num_addresses > 256:
        raise RuntimeError(f"{network} is too large to probe automatically")
    command = ["arp-scan", "--interface", interface, "--quiet", "--retry=3", str(network)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"cannot run arp-scan: {error}") from error
    if result.returncode:
        raise RuntimeError(f"arp-scan exited with status {result.returncode}: {result.stderr.strip()[-300:]}")
    peers = {}
    for row in result.stdout.splitlines():
        fields = row.split()
        if len(fields) < 2 or not MAC.fullmatch(fields[1]):
            continue
        try:
            peers[fields[1].lower()] = str(IPv4Address(fields[0]))
        except ValueError:
            continue
    return peers
