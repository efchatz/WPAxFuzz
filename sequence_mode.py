"""Passive observation of the AP/STA pair selected at fuzzer startup."""

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from cli_input import MenuBack, MenuQuit
from link_state_observer import estimate, observations_from_pcap
from terminal_ui import details, note, screen, section


CAPTURE_SECONDS = 45


def observe_pair(interface, channel, ap, sta, *, seconds=CAPTURE_SECONDS):
    """Capture briefly on the wizard's interface; retain only the JSON report."""
    if not 1 <= seconds <= 300:
        raise ValueError("capture duration must be 1–300 seconds")
    with TemporaryDirectory(prefix="wpax-observe-") as directory:
        capture = Path(directory) / "link.pcapng"
        result = subprocess.run(
            ["tshark", "-i", interface, "-a", f"duration:{seconds}", "-w", str(capture)],
            capture_output=True, text=True, timeout=seconds + 20, check=False,
        )
        if result.returncode or not capture.is_file():
            raise RuntimeError(result.stderr.strip() or "passive capture failed")
        report = estimate(observations_from_pcap(capture, ap, sta), ap, sta)
    report["capture_seconds"] = seconds
    report["interface"] = interface
    report["channel"] = channel
    return report


def run_observer_mode():
    """Capture the already selected pair, then return to the test menu."""
    screen("Sequence mode / link observer", "Observing the AP and STA selected at startup.", hero=True)
    try:
        config = json.loads(Path("src/config.json").read_text(encoding="utf-8"))
        ap_info = config["AP_info"]
        ap = ap_info["AP_MAC_ADDRESS"]
        sta = config["STA_info"]["TARGETED_STA_MAC_ADDRESS"]
        interface = config["ATT_interface_info"]["ATTACKING_INTERFACE"]
        channel = str(ap_info["AP_CHANNEL"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        note(f"Selected target could not be loaded: {error}", "error")
        return 2

    section("1 / 2  Passively observe the selected link")
    details("Capture", (("AP", ap), ("STA", sta), ("Interface", interface),
                        ("Channel", channel), ("Duration", f"{CAPTURE_SECONDS} seconds")))
    note("No fuzzing frames will be sent. Use the selected station normally during the capture.")
    answer = input("Press Enter to capture, b to return, or q to quit: ").strip().lower()
    if answer in ("b", "back"):
        raise MenuBack()
    if answer in ("q", "quit"):
        raise MenuQuit()
    if answer:
        note("Enter, b, or q is required.", "warning")
        return 2
    try:
        report = observe_pair(interface, channel, ap, sta)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        note(f"Observation failed: {error}", "error")
        return 2

    report_path = Path("Logs") / ("link-observation-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    section("2 / 2  Link-state estimate")
    details("Result", (("State", report["state"]), ("Confidence", report["confidence"]),
                       ("Pair observations", report["observations"]), ("Report", str(report_path))))
    for item in report["evidence"][-8:]:
        print(f"  {item['kind']}: {item['interpretation']}")
    note("This is an observation, not proof that the peer accepted every captured frame.")
    input("Press Enter to return to the test menu: ")
    return 0
