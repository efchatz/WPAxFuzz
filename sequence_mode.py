"""Passive observation of the AP/STA pair selected at fuzzer startup."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import subprocess

from cli_input import MenuBack, MenuQuit
from link_state_observer import estimate, observations_from_pcap, target_profile_from_pcap
from sequence_harness import build_initial_harness
from terminal_ui import details, note, screen, section


CAPTURE_SECONDS = 120


def observe_pair(interface, channel, ap, sta, *, capture_path, seconds=CAPTURE_SECONDS):
    """Capture on the selected interface and retain evidence for later review."""
    if not 1 <= seconds <= 300:
        raise ValueError("capture duration must be 1–300 seconds")
    capture = Path(capture_path)
    capture.parent.mkdir(parents=True, exist_ok=True)
    tuned = subprocess.run(
        ["iw", "dev", interface, "set", "channel", str(channel)],
        capture_output=True, text=True, timeout=10, check=False,
    )
    if tuned.returncode:
        raise RuntimeError(f"could not set {interface} to channel {channel}: {tuned.stderr.strip()}")
    info = subprocess.run(
        ["iw", "dev", interface, "info"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    match = re.search(r"\bchannel\s+(\d+)\b", info.stdout) if not info.returncode else None
    if not match or match.group(1) != str(channel):
        raise RuntimeError(f"{interface} is not confirmed on channel {channel}; capture stopped")
    result = subprocess.run(
        ["tshark", "-i", interface, "-a", f"duration:{seconds}", "-w", str(capture)],
        capture_output=True, text=True, timeout=seconds + 20, check=False,
    )
    if result.returncode or not capture.is_file():
        raise RuntimeError(result.stderr.strip() or "passive capture failed")
    final_info = subprocess.run(
        ["iw", "dev", interface, "info"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    final_match = re.search(r"\bchannel\s+(\d+)\b", final_info.stdout) if not final_info.returncode else None
    report = estimate(observations_from_pcap(capture, ap, sta), ap, sta)
    report["target_profile"] = target_profile_from_pcap(capture, ap, sta)
    report["capture_file"] = str(capture)
    report["capture_bytes"] = capture.stat().st_size
    digest = sha256()
    with capture.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    report["capture_sha256"] = digest.hexdigest()
    report["capture_seconds"] = seconds
    report["interface"] = interface
    report["channel"] = channel
    report["capture_channel_confirmed"] = match.group(1)
    report["capture_channel_end"] = final_match.group(1) if final_match else "unknown"
    if report["capture_channel_end"] != str(channel):
        report["limits"].append("radio channel differed or could not be verified after capture")
    return report


def run_observer_mode():
    """Capture the already selected pair, then return to the test menu."""
    screen("Sequence mode / observe and trial", "Observe the selected link, then optionally test one sequence.", hero=True)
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
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    capture_path = Path("Logs") / f"link-observation-{stamp}.pcapng"
    report_path = capture_path.with_suffix(".json")
    try:
        report = observe_pair(interface, channel, ap, sta, capture_path=capture_path)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        note(f"Observation failed: {error}", "error")
        return 2

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    note("Asking the local harness agent; the rule catalog remains available if it is offline.")
    harness = build_initial_harness(report, use_local_agent=True)
    harness_path = capture_path.with_name(capture_path.stem + "-harness.json")
    harness_path.write_text(json.dumps(harness, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    section("2 / 2  Link-state estimate and initial harness")
    profile = report["target_profile"]
    details("Result", (("State", report["state"]), ("Confidence", report["confidence"]),
                       ("Pair observations", report["observations"]),
                       ("Management/EAPOL", sum(count for kind, count in profile["pair_event_counts"].items()
                                                if kind not in ("data",))),
                       ("AP advertisements", len(profile["ap_advertisements"])),
                       ("STA requests", len(profile["sta_association_requests"])),
                       ("Channel at end", report["capture_channel_end"]),
                       ("Agent", harness["agent"]["status"]),
                       ("Report", str(report_path)), ("Capture", str(capture_path)),
                       ("Harness", str(harness_path))))
    for item in report["evidence"][-8:]:
        print(f"  {item['kind']}: {item['interpretation']}")
    for seed in harness["seeds"]:
        frames = " -> ".join(step["frame"] for step in seed["steps"]) or "none"
        note(f"Harness {seed['id']} ({seed['validation']['status']}): candidate sequence {frames}")
        if seed["expected_observations"]:
            expected = " -> ".join(item["frame"] for item in seed["expected_observations"])
            note(f"  Expected AP observations: {expected}")
        note(f"  {len(seed['validation']['blockers'])} validation blocker(s); review details in the harness JSON.")
    note("This is an observation, not proof that the peer accepted every captured frame.")
    if report["capture_channel_end"] != str(channel):
        note("The radio was no longer on the selected channel at capture end; treat missing evidence cautiously.", "warning")
    note("The saved capture includes other devices heard on this channel; handle it as network data.")
    trial_answer = input("Start bounded sequence trials with heartbeat monitoring? [y/N]: ").strip().lower()
    if trial_answer in ("y", "yes"):
        from beta_fuzzer import local_ipv4_for_target
        from sequence_trial import propose_next_harness, run_bounded_trial

        monitor = config.get("MONITOR_info", {})
        if monitor.get("MODE") != "heartbeat_beta":
            note("Heartbeat monitoring is not configured for this target. Run the setup wizard first.", "warning")
        else:
            target_ip = config["STA_info"].get("TARGETED_STA_IP_ADDRESS")
            try:
                url = f"http://{local_ipv4_for_target(target_ip)}:{int(monitor['PORT'])}/"
                note(f"Keep the heartbeat page open on the selected STA: {url}")
                note("The trial sends at most four frames, then watches the target for 15 seconds.")
                cycle = 1
                while True:
                    result, trial_path = run_bounded_trial(
                        config, report, harness, capture_path,
                        ready=(lambda active_url: input(
                            f"Heartbeat server is ready at {active_url}. Open it on the target, then press Enter: "
                        )) if cycle == 1 else (lambda _active_url: None),
                    )
                    details(f"Trial {cycle} result", (("Status", result["status"]),
                                                      ("Frames sent", result["frames_sent"]),
                                                      ("Event log", result["event_log"]),
                                                      ("Result", str(trial_path))))
                    if result["status"] not in ("healthy_after_trial", "heartbeat_loss_observed"):
                        note("Trial stopped; review the result before another transmission.", "warning")
                        break
                    note("Asking the local agent for a next plan; it will not run automatically.")
                    next_harness = propose_next_harness(report, harness, result)
                    if next_harness is None or next_harness["agent"]["status"] == "feedback_fallback":
                        note("No validated next proposal is available.", "warning")
                        break
                    next_path = capture_path.with_name(capture_path.stem + f"-cycle-{cycle + 1}-harness.json")
                    next_path.write_text(json.dumps(next_harness, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
                    frames = " -> ".join(step["frame"] for step in next_harness["seeds"][0]["steps"])
                    note(f"Next proposed harness: {frames}")
                    note(f"Saved to {next_path}")
                    answer = input("Press Enter to run this bounded trial, or q to stop: ").strip().lower()
                    if answer in ("q", "quit", "b", "back"):
                        break
                    if answer:
                        note("Next trial was not started; Enter is required.", "warning")
                        break
                    harness = next_harness
                    cycle += 1
            except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
                note(f"Trial could not start: {error}", "error")
    input("Press Enter to return to the test menu: ")
    return 0
