"""Read passive airodump-ng observations and the local ARP table."""

import csv
from ipaddress import IPv4Address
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
