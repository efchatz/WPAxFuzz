"""One bounded, opt-in trial of a fuzzer-origin sequence with feedback."""

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import subprocess
from time import sleep

from beta_fuzzer import HeartbeatServer, EventLog, confirmed_loss, local_ipv4_for_target
from harness_templates import enrich_harness
from link_state_observer import normalize_mac, observations_from_pcap
from local_harness_agent import apply_proposal, propose_with_ollama
from sequence_harness import build_initial_harness


MAX_TRIAL_FRAMES = 4
BASELINE_QUIET_SECONDS = 5
OBSERVE_SECONDS = 15
INTERFRAME_SECONDS = 0.5


def ap_rates_from_capture(path, ap):
    """Use the selected AP's advertised rates for a probe-request baseline."""
    from scapy.all import Dot11, Dot11Elt, PcapReader

    ap = normalize_mac(ap)
    with PcapReader(str(path)) as packets:
        for packet in packets:
            if not packet.haslayer(Dot11):
                continue
            frame = packet[Dot11]
            if frame.type != 0 or frame.subtype not in (5, 8):
                continue
            if (frame.addr2 or "").lower() != ap or (frame.addr3 or "").lower() != ap:
                continue
            rates = None
            extended = None
            element = packet.getlayer(Dot11Elt)
            while isinstance(element, Dot11Elt):
                if int(element.ID) == 1:
                    rates = bytes(element.info)
                elif int(element.ID) == 50:
                    extended = bytes(element.info)
                element = element.payload
            if rates and 1 <= len(rates) <= 8:
                return rates, extended or b""
    raise ValueError("selected AP's supported-rate values were not captured")


def build_trial_frames(harness, capture_path, interface):
    """Construct only fuzzer-origin frames from the selected, bounded seed."""
    from scapy.all import Dot11, Dot11Elt, Dot11ProbeReq, RadioTap, get_if_hwaddr

    selected = harness.get("agent", {}).get("selected_seed", "active_link_cross_family")
    seed = next((item for item in harness["seeds"] if item["id"] == selected), None)
    if seed is None or seed["id"] != "active_link_cross_family":
        raise ValueError("selected seed has no fuzzer-origin trial baseline")
    if not 1 <= len(seed["steps"]) <= MAX_TRIAL_FRAMES:
        raise ValueError("trial sequence must contain 1–4 frames")
    if any(step["sender"] != "fuzzer" or step["frame"] not in ("probe_request", "rts")
           for step in seed["steps"]):
        raise ValueError("trial sequence contains a frame that needs target-side control")
    ap = normalize_mac(harness["target"]["ap"])
    source = normalize_mac(get_if_hwaddr(interface))
    if int(source.split(":")[0], 16) & 1 or source == ap or source == harness["target"]["sta"]:
        raise ValueError("fuzzer interface has no distinct unicast transmitter address")
    rates, extended = ap_rates_from_capture(capture_path, ap)
    frames = []
    for index, step in enumerate(seed["steps"]):
        if step["frame"] == "probe_request":
            frame = (RadioTap() / Dot11(type=0, subtype=4, addr1=ap, addr2=source,
                                       addr3=ap, SC=(index % 4096) << 4) /
                     Dot11ProbeReq() / Dot11Elt(ID=0, info=b"") /
                     Dot11Elt(ID=1, info=rates))
            if extended:
                frame = frame / Dot11Elt(ID=50, info=extended)
        else:
            # A short, fixed duration bounds reservation; no value is mutated
            # in this first baseline trial.
            frame = RadioTap() / Dot11(type=1, subtype=11, addr1=ap,
                                      addr2=source, ID=44)
        parsed = RadioTap(bytes(frame))[Dot11]
        if (parsed.addr1 or "").lower() != ap or (parsed.addr2 or "").lower() != source:
            raise ValueError("constructed frame failed address round-trip validation")
        frames.append(frame)
    return seed, source, frames


def verify_channel(interface, channel):
    result = subprocess.run(["iw", "dev", interface, "info"], capture_output=True,
                            text=True, timeout=10, check=False)
    match = re.search(r"\bchannel\s+(\d+)\b", result.stdout) if result.returncode == 0 else None
    if not match or match.group(1) != str(channel):
        raise RuntimeError(f"{interface} is not confirmed on channel {channel}")


def observed_trial_frames(path, source):
    """A same-radio capture is supporting evidence, not proof of AP receipt."""
    from scapy.all import Dot11, PcapReader

    counts = Counter()
    if not path.is_file():
        return counts
    with PcapReader(str(path)) as packets:
        for packet in packets:
            if not packet.haslayer(Dot11):
                continue
            frame = packet[Dot11]
            if (frame.addr2 or "").lower() != source:
                continue
            if frame.type == 0 and frame.subtype == 4:
                counts["probe_request"] += 1
            elif frame.type == 1 and frame.subtype == 11:
                counts["rts"] += 1
    return counts


def propose_next_harness(report, previous, result):
    """Save a proposed next sequence; never execute it automatically."""
    if result["status"] not in ("healthy_after_trial", "heartbeat_loss_observed"):
        return None
    selected = result["seed_id"]
    next_harness = build_initial_harness(report)
    next_harness["seeds"] = [seed for seed in next_harness["seeds"] if seed["id"] == selected]
    feedback = {"previous_sequence": result["steps"], "outcome": result["status"],
                "frames_sent": result["frames_sent"],
                "pair_event_counts_after": result.get("pair_event_counts_after", {})}
    try:
        if result["status"] == "heartbeat_loss_observed":
            proposal = {"seed_id": selected,
                        "sequence": [f"{frame}:fuzzer" for frame in result["steps"]]}
            agent_status = "confirmation_replay_proposed"
        else:
            proposal = propose_with_ollama(report, next_harness, feedback=feedback)
            if proposal is None:
                return None
            proposed_frames = [action.split(":", 1)[0] for action in proposal["sequence"]]
            if proposed_frames == result["steps"]:
                if len(set(proposal["sequence"])) > 1:
                    proposal["sequence"] = list(reversed(proposal["sequence"]))
                elif len(proposal["sequence"]) < MAX_TRIAL_FRAMES:
                    proposal["sequence"].append(proposal["sequence"][0])
                else:
                    proposal["sequence"] = proposal["sequence"][:-1]
            agent_status = "accepted_feedback_proposal"
        apply_proposal(next_harness, proposal)
        next_harness["agent"] = {"backend": "local_ollama", "status": agent_status}
    except (OSError, ValueError, KeyError, TypeError) as error:
        next_harness["agent"] = {"backend": "local_ollama", "status": "feedback_fallback",
                                 "reason": str(error)[:200]}
    next_harness["parent_harness_sha256"] = sha256(
        json.dumps(previous, sort_keys=True).encode("utf-8")
    ).hexdigest()
    next_harness["feedback"] = feedback
    enrich_harness(next_harness, report)
    previous_generation = max((seed.get("lineage", {}).get("generation", 0)
                               for seed in previous.get("seeds", [])), default=0)
    for seed in next_harness["seeds"]:
        seed["lineage"]["generation"] = previous_generation + 1
        seed["lineage"]["parent"] = result["seed_id"]
        seed["ready_for_transmission"] = False
    return next_harness


def run_bounded_trial(config, report, harness, capture_path, *, sender=None, pause=sleep,
                      ready=lambda _url: None):
    """One no-transmission control, one short sequence, and observation."""
    from scapy.all import sendp

    sender = sender or sendp
    monitor = config.get("MONITOR_info", {})
    if monitor.get("MODE") != "heartbeat_beta":
        raise ValueError("heartbeat monitoring must be configured by the setup wizard")
    target_ip = config["STA_info"]["TARGETED_STA_IP_ADDRESS"]
    interface = config["ATT_interface_info"]["ATTACKING_INTERFACE"]
    port = int(monitor["PORT"])
    token = monitor["TOKEN"]
    if not isinstance(token, str) or not token or not 1024 <= port <= 65535:
        raise ValueError("invalid saved heartbeat settings")
    if config["AP_info"]["AP_MAC_ADDRESS"].lower() != harness["target"]["ap"]:
        raise ValueError("saved AP changed after observation")
    if config["STA_info"]["TARGETED_STA_MAC_ADDRESS"].lower() != harness["target"]["sta"]:
        raise ValueError("saved STA changed after observation")
    verify_channel(interface, harness["target"]["channel"])
    seed, source, frames = build_trial_frames(harness, capture_path, interface)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    event_path = Path("Logs") / f"sequence-trial-{stamp}.jsonl"
    air_path = Path("Logs") / f"sequence-trial-{stamp}.pcapng"
    result_path = Path("Logs") / f"sequence-trial-{stamp}.json"
    heartbeat = HeartbeatServer(target_ip, port, token)
    events = EventLog(event_path)
    events.write("trial_prepared", seed_id=seed["id"], source=source,
                 steps=[step["frame"] for step in seed["steps"]],
                 capture=str(capture_path))
    result = {"format": 1, "seed_id": seed["id"],
              "steps": [step["frame"] for step in seed["steps"]],
              "frames_sent": 0, "status": "not_started",
              "event_log": str(event_path), "air_capture": str(air_path),
              "source_harness_sha256": sha256(json.dumps(harness, sort_keys=True).encode()).hexdigest()}
    capture = None
    try:
        heartbeat.start()
        result["heartbeat_url"] = f"http://{local_ipv4_for_target(target_ip)}:{port}/"
        ready(result["heartbeat_url"])
        if not heartbeat.baseline(timeout=30):
            result["status"] = "baseline_unhealthy"
            events.write("baseline_unhealthy")
            return result, result_path
        events.write("baseline_healthy")
        pause(BASELINE_QUIET_SECONDS)
        if confirmed_loss(heartbeat, events, "no_transmission_control"):
            result["status"] = "control_unhealthy"
            events.write("control_unhealthy")
            return result, result_path
        events.write("control_healthy")
        capture = subprocess.Popen(["tshark", "-i", interface, "-a", "duration:30",
                                    "-w", str(air_path)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        pause(1)
        if capture.poll() is not None:
            raise RuntimeError("trial capture exited before transmission")
        for index, frame in enumerate(frames):
            sender(frame, iface=interface, count=1, verbose=False)
            result["frames_sent"] += 1
            events.write("frame_sent", index=index, frame_type=seed["steps"][index]["frame"],
                         frame_hex=bytes(frame).hex(),
                         frame_sha256=sha256(bytes(frame)).hexdigest())
            if index + 1 < len(frames):
                pause(INTERFRAME_SECONDS)
        result["status"] = "healthy_after_trial"
        for _ in range(OBSERVE_SECONDS):
            pause(1)
            if not heartbeat.healthy() and confirmed_loss(heartbeat, events, "post_sequence"):
                result["status"] = "heartbeat_loss_observed"
                break
        events.write("trial_outcome", status=result["status"])
    except KeyboardInterrupt:
        result["status"] = "interrupted"
        events.write("interrupted")
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        result["status"] = "trial_error"
        result["error"] = str(error)
        events.write("trial_error", detail=str(error))
    finally:
        if capture is not None and capture.poll() is None:
            capture.terminate()
            try:
                capture.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture.kill()
                capture.wait(timeout=5)
        heartbeat.stop()
        events.close()
        if air_path.is_file():
            result["air_capture_bytes"] = air_path.stat().st_size
            result["own_frames_seen"] = dict(observed_trial_frames(air_path, source))
            pair_counts = Counter(item["kind"] for item in observations_from_pcap(
                air_path, harness["target"]["ap"], harness["target"]["sta"]
            ))
            result["pair_event_counts_after"] = dict(pair_counts)
        if result["status"] in ("healthy_after_trial", "heartbeat_loss_observed"):
            seen = sum(result.get("own_frames_seen", {}).values())
            if seen < result["frames_sent"]:
                result["health_observation"] = result["status"]
                result["status"] = "transmission_unverified"
        result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result, result_path
