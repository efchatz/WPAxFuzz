"""Opt-in heartbeat fuzzing with timed candidate capture and replay."""

from collections import deque
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
import json
from pathlib import Path
import secrets
import subprocess
import threading
from time import monotonic, monotonic_ns, sleep
from urllib.parse import parse_qs, urlsplit

from cli_input import MenuBack, MenuQuit, read_mode
from cli_menu import (
    CONTROL_EXTENSION_OPTIONS, CONTROL_OPTIONS, DATA_OPTIONS, MANAGEMENT_OPTIONS,
    choose_frame, choose_menu, read_direction, choose_frame_settings,
)
from terminal_ui import screen, section, details, note, progress


HEARTBEAT_MAX_AGE = 3.5
CHECK_INTERVAL = 1.0
MISSES_TO_CONFIRM = 3
SETTLE_SECONDS = 4.0
CANDIDATE_WINDOW_SECONDS = 15.0
INTER_GROUP_WASHOUT_SECONDS = 15.0
MAX_REPLAY_TRIALS = 20


class HeartbeatServer:
    """Accept heartbeats only from the configured STA IP and this run's token."""

    def __init__(self, target_ip, port=8765, token=None):
        self.target_ip = str(IPv4Address(target_ip))
        self.port = port
        self.token = token or secrets.token_urlsafe(24)
        self.last_seen = None
        self.count = 0
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    def start(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlsplit(self.path)
                if self.client_address[0] != owner.target_ip:
                    self.send_error(403)
                    return
                if path.path == "/":
                    page = (
                        "<!doctype html><meta name='viewport' content='width=device-width'>"
                        "<h1>WPAxFuzz heartbeat</h1><p>Keep this page open while testing.</p>"
                        "<p id='status'>Connecting...</p><script>"
                        f"const token={json.dumps(owner.token)};"
                        "async function beat(){try{const r=await fetch('/heartbeat?token='+"
                        "encodeURIComponent(token)+'&t='+Date.now(),{cache:'no-store'});"
                        "document.getElementById('status').textContent=r.ok?'Connected':'Server rejected heartbeat';}"
                        "catch(e){document.getElementById('status').textContent='Connection lost';}}"
                        "beat();setInterval(beat,1000);</script>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(page)))
                    self.end_headers()
                    self.wfile.write(page)
                elif path.path == "/heartbeat" and parse_qs(path.query).get("token") == [owner.token]:
                    with owner._lock:
                        owner.last_seen = monotonic()
                        owner.count += 1
                    self.send_response(204)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                else:
                    self.send_error(404)

            def log_message(self, _format, *_args):
                return

        self._server = ThreadingHTTPServer(("0.0.0.0", self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=3)

    def healthy(self):
        with self._lock:
            last_seen = self.last_seen
        return last_seen is not None and monotonic() - last_seen <= HEARTBEAT_MAX_AGE

    def baseline(self, timeout=30):
        deadline = monotonic() + timeout
        consecutive = 0
        previous_count = -1
        while monotonic() < deadline:
            with self._lock:
                count = self.count
            if count > previous_count and self.healthy():
                consecutive += 1
            else:
                consecutive = 0
            if consecutive >= 3:
                return True
            previous_count = count
            sleep(CHECK_INTERVAL)
        return False


class EventLog:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("w", encoding="utf-8")
        self.sequence = 0
        self.cycle = None

    def write(self, kind, **details):
        self.sequence += 1
        record = {
            "seq": self.sequence,
            "kind": kind,
            "wall_time_utc": datetime.now(timezone.utc).isoformat(),
            "monotonic_ns": monotonic_ns(),
            **details,
        }
        if self.cycle is not None:
            record["cycle"] = self.cycle
        self._file.write(json.dumps(record, sort_keys=True) + "\n")
        self._file.flush()
        return record

    def close(self):
        self._file.close()


def confirmed_loss(heartbeat, events, phase):
    """Require repeated misses; a single delayed browser heartbeat is inconclusive."""
    for attempt in range(MISSES_TO_CONFIRM):
        healthy = heartbeat.healthy()
        events.write("health_observation", phase=phase, healthy=healthy, attempt=attempt + 1)
        if healthy:
            return False
        if attempt + 1 < MISSES_TO_CONFIRM:
            sleep(CHECK_INTERVAL)
    return True


def wait_for_recovery(heartbeat, events, timeout=90):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if heartbeat.baseline(timeout=4):
            events.write("recovered")
            return True
    events.write("recovery_timeout")
    return False


def frame_hex(frame):
    return bytes(frame).hex()


class BetaRunner:
    def __init__(self, heartbeat, sender, generator, interface, events, *, batch_size=4, max_frames=200,
                 field_group="selected field group", starting_send_id=0):
        self.heartbeat = heartbeat
        self.sender = sender
        self.generator = generator
        self.interface = interface
        self.events = events
        self.batch_size = batch_size
        self.max_frames = max_frames
        self.field_group = field_group
        self.sent = deque()
        self.send_id = starting_send_id
        self.starting_send_id = starting_send_id
        self.last_healthy = None

    def send_frame(self, frame, phase):
        # A generated or attempted frame is never logged as transmitted.
        self.sender(frame, iface=self.interface, count=1, verbose=0)
        self.send_id += 1
        raw = frame_hex(frame)
        record = self.events.write(
            "sent", send_id=self.send_id, phase=phase,
            field_group=self.field_group, sha256=sha256(bytes.fromhex(raw)).hexdigest(), frame_hex=raw,
        )
        self.sent.append((monotonic(), self.send_id, frame))
        return record

    def trial(self, frames, phase):
        phase = f"{self.field_group}/{phase}" if self.field_group else phase
        if not self.heartbeat.healthy():
            self.events.write("trial_skipped_unhealthy", phase=phase)
            return None
        for frame in frames:
            if not self.heartbeat.healthy():
                self.events.write("paused_on_first_miss", phase=phase)
                return True if confirmed_loss(self.heartbeat, self.events, phase) else None
            self.send_frame(frame, phase)
        sleep(SETTLE_SECONDS)
        return confirmed_loss(self.heartbeat, self.events, phase)

    def recover(self):
        print("Waiting for the target heartbeat to recover. Reconnect it or reopen the page if needed.")
        return wait_for_recovery(self.heartbeat, self.events)

    def record_observed_loss(self):
        cutoff = self.last_healthy - CANDIDATE_WINDOW_SECONDS
        candidates = [item for item in self.sent if item[0] >= cutoff]
        candidate_ids = [item[1] for item in candidates]
        self.events.write("heartbeat_loss_observed", candidate_ids=candidate_ids,
                          field_group=self.field_group)
        note(f"Heartbeat loss observed in {self.field_group}. Logged {len(candidates)} recent frame(s); moving on after recovery.", "warning")
        return {"status": "heartbeat_loss_observed", "candidate_ids": candidate_ids,
                "frames_sent": self.send_id - self.starting_send_id}

    def replay(self, candidates):
        if not self.recover():
            return {"status": "unconfirmed_no_recovery", "candidate_ids": [item[1] for item in candidates]}
        current = list(candidates)
        trials = 0

        def test(items, label):
            nonlocal trials
            if trials >= MAX_REPLAY_TRIALS:
                return None
            trials += 1
            outcome = self.trial([item[2] for item in items], label)
            self.events.write("replay_result", phase=label, candidate_ids=[item[1] for item in items], outcome=outcome)
            if outcome and not self.recover():
                return "no_recovery"
            return outcome

        initial = test(current, "replay_full")
        if initial is not True:
            return {"status": "not_reproduced" if initial is False else "inconclusive", "candidate_ids": [item[1] for item in current]}
        while len(current) > 1 and trials < MAX_REPLAY_TRIALS:
            midpoint = len(current) // 2
            reduced = False
            for label, half in (("replay_first_half", current[:midpoint]), ("replay_second_half", current[midpoint:])):
                outcome = test(half, label)
                if outcome == "no_recovery" or outcome is None:
                    return {"status": "inconclusive", "candidate_ids": [item[1] for item in current]}
                if outcome:
                    current = half
                    reduced = True
                    break
            if not reduced:
                break
        # One initial reproduction plus two independent repeats are required.
        repeats = [test(current, "replay_confirmation") for _ in range(2)]
        status = "reproduced_single_frame" if len(current) == 1 and repeats == [True, True] else (
            "reproduced_sequence" if repeats == [True, True] else "inconclusive"
        )
        return {"status": status, "candidate_ids": [item[1] for item in current], "trials": trials}

    def run(self):
        if not self.heartbeat.baseline():
            self.events.write("baseline_failed", field_group=self.field_group)
            return {"status": "baseline_failed"}
        self.last_healthy = monotonic()
        self.events.write("baseline_ready", field_group=self.field_group)
        note(f"Heartbeat verified. Starting {self.field_group}.", "success")
        generated = 0
        completed_batches = 0
        total_batches = (self.max_frames + self.batch_size - 1) // self.batch_size
        while generated < self.max_frames:
            batch = []
            for _ in range(min(self.batch_size, self.max_frames - generated)):
                batch.append(self.generator())
                generated += 1
            outcome = self.trial(batch, "discovery")
            if outcome is None:
                self.events.write("stopped_unhealthy", field_group=self.field_group)
                return {"status": "stopped_unhealthy"}
            if outcome:
                return self.record_observed_loss()
            self.last_healthy = monotonic()
            self.events.write("batch_healthy", sent_count=self.send_id, field_group=self.field_group)
            completed_batches += 1
            sent_here = self.send_id - self.starting_send_id
            progress("frames", sent_here, self.max_frames,
                     f"batch {completed_batches}/{total_batches} · heartbeat healthy")
            while self.sent and self.sent[0][0] < self.last_healthy - CANDIDATE_WINDOW_SECONDS:
                self.sent.popleft()
        note(f"Observing for {INTER_GROUP_WASHOUT_SECONDS:g}s before the next field group.")
        deadline = monotonic() + INTER_GROUP_WASHOUT_SECONDS
        while monotonic() < deadline:
            sleep(max(0, min(CHECK_INTERVAL, deadline - monotonic())))
            if not self.heartbeat.healthy() and confirmed_loss(self.heartbeat, self.events, f"{self.field_group}/washout"):
                return self.record_observed_loss()
        self.events.write("washout_healthy", field_group=self.field_group)
        return {"status": "no_failure", "frames_sent": self.send_id - self.starting_send_id}


def ask_positive_int(prompt, default, maximum, *, minimum=1):
    while True:
        hint = f"{minimum}–{maximum}" if default is None else f"Enter = {default}; {minimum}–{maximum}"
        raw = input(f"{prompt} ({hint}): ").strip()
        if raw.lower() in ("b", "back"):
            raise MenuBack()
        if raw.lower() in ("q", "quit"):
            raise MenuQuit()
        if not raw and default is not None:
            raw = str(default)
        if raw.isdigit() and minimum <= int(raw) <= maximum:
            return int(raw)
        note(f"Enter a number from {minimum} to {maximum}.", "warning")


def local_ipv4_for_target(target_ip):
    route = json.loads(subprocess.check_output(
        ["ip", "-j", "-4", "route", "get", target_ip], text=True,
    ))[0]
    return route.get("prefsrc") or route["src"]


def choose_generators(ap_mac, sta_mac, interface, ssid, family=None):
    if family is None:
        family = choose_menu(("Management", "Control", "Data"), "Select frame family: ")
    if family is None:
        return None
    while True:
        mode = read_mode()
        if mode is None:
            return None
        try:
            settings = choose_frame_settings(family, mode)
        except MenuBack:
            continue
        if settings is None:
            return None
        choice, direction, extension = settings
        break
    if family == 1:
        from Mngmt_frames.Beacon import Beacon
        from Mngmt_frames.Probe_request import ProbeReq
        from Mngmt_frames.Probe_response import Proberesp
        from Mngmt_frames.AssoReq import AssoReq
        from Mngmt_frames.AssoResp import AssoResp
        from Mngmt_frames.ReassoReq import ReassoReq
        from Mngmt_frames.ReassoResp import ReassoResp
        from Mngmt_frames.Authentication import Authentication

        classes = (Beacon, ProbeReq, Proberesp, AssoReq, AssoResp, ReassoReq, ReassoResp, Authentication)
        cls = classes[choice - 1]
        if choice in (1, 3):
            instance = cls(mode, MANAGEMENT_OPTIONS[choice - 1], sta_mac, ap_mac, interface, ssid, direction)
        elif choice in (2, 4, 6):
            instance = cls(mode, MANAGEMENT_OPTIONS[choice - 1], ap_mac, sta_mac, interface, ssid)
        elif choice == 7:
            instance = cls(mode, MANAGEMENT_OPTIONS[choice - 1], sta_mac, ap_mac, interface, direction)
        elif choice == 5:
            instance = cls(mode, MANAGEMENT_OPTIONS[choice - 1], sta_mac, ap_mac, interface, direction)
        else:
            instance = cls(mode, MANAGEMENT_OPTIONS[choice - 1], ap_mac, sta_mac, interface)
        prefix = f"management/{MANAGEMENT_OPTIONS[choice - 1]}"
        stages = [
            (f"{prefix}/{name}", lambda fn=state["send_function"]: fn(mode))
            for name, state in instance.fuzzer_state.items() if name != "allowed"
        ]
        if choice == 8 and mode == "standard":
            from itertools import cycle, product
            from scapy.all import Dot11Auth
            allowed = cycle(product(instance.algo_vals, instance.sequence_vals, instance.status_vals))

            def allowed_frame():
                algorithm, sequence, status = next(allowed)
                return instance.construct_MAC_header(11, instance.dest_addr, instance.source_addr, instance.dest_addr) / Dot11Auth(
                    algo=algorithm, seqnum=sequence, status=status,
                )

            stages.append((f"{prefix}/allowed values", allowed_frame))
        return stages

    dest, source = (sta_mac, ap_mac) if direction == 1 else (ap_mac, sta_mac)
    if family == 2:
        from Ctrl_frames.ControlFrames import ControlFrames
        instance = ControlFrames(dest, source, interface, mode, choice, extension)
        options = CONTROL_OPTIONS
    else:
        from Data_frames.DataFrames import DataFrames
        instance = DataFrames(dest, source, interface, mode, choice, direction == 1)
        options = DATA_OPTIONS
    prefix = f"{'control' if family == 2 else 'data'}/{options[choice - 1]}"
    stages = []
    for name, state in instance.fuzzer_state.items():
        function = state["send_function"]
        if family == 2 and choice == 3 and name == "payload":
            generator = lambda fn=function: fn(extension)
        else:
            generator = lambda fn=function: fn()
        stages.append((f"{prefix}/{name}", generator))
    return stages


def choose_run_size(group_count):
    while True:
        batch_size = ask_positive_int("Total frames per batch", None, 32)
        while True:
            try:
                max_frames = ask_positive_int(
                    "Maximum discovery frames per cycle", 200, 2000,
                    minimum=group_count,
                )
            except MenuBack:
                break
            try:
                cycles = ask_positive_int("Fuzzing cycles", None, 100)
            except MenuBack:
                continue
            return batch_size, max_frames, cycles


OBSERVED_LOSS_STATUS = "heartbeat_loss_observed"
CONTINUE_STATUSES = {"no_failure", OBSERVED_LOSS_STATUS}


def run_fuzz_cycles(heartbeat, sender, groups, interface, events, *, batch_size, max_frames, cycles):
    """Run each field group once per cycle, logging losses without replay."""
    excluded = set()
    total_sent = 0
    completed_cycles = 0
    observations = []
    for cycle in range(1, cycles + 1):
        events.cycle = None
        active = [(name, generator) for name, generator in groups if name not in excluded]
        if not active:
            events.write("all_groups_excluded", next_cycle=cycle, excluded_groups=sorted(excluded))
            break
        per_group, remainder = divmod(max_frames, len(active))
        budgets = [per_group + (index < remainder) for index in range(len(active))]
        events.cycle = cycle
        section(f"Fuzzing cycle {cycle}/{cycles}", f"{len(active)} active field groups · {max_frames} discovery frames")
        events.write("cycle_start", active_groups=[name for name, _ in active], group_budgets=budgets)
        for index, ((name, generator), budget) in enumerate(zip(active, budgets), 1):
            section(f"Field group {index}/{len(active)}", f"{name} · {budget} frames")
            events.write("field_group_start", field_group=name, budget=budget)
            runner = BetaRunner(heartbeat, sender, generator, interface, events,
                                batch_size=batch_size, max_frames=budget,
                                field_group=name, starting_send_id=total_sent)
            result = runner.run()
            send_id = getattr(runner, "send_id", None)
            total_sent = send_id if isinstance(send_id, int) else total_sent + result.get("frames_sent", 0)
            events.write("field_group_result", field_group=name, **result)
            status = result["status"]
            if status == OBSERVED_LOSS_STATUS:
                excluded.add(name)
                observations.append({"cycle": cycle, "field_group": name, **result})
                events.write("field_group_excluded", field_group=name, reason=status,
                             starting_next_cycle=cycle + 1)
                note(f"Logged heartbeat loss in {name}; this group is excluded from later cycles.", "warning")
                more_groups = index < len(active)
                more_cycles = cycle < cycles and any(
                    active_name not in excluded for active_name, _ in active
                )
                if more_groups or more_cycles:
                    note("Waiting for the target heartbeat to recover before the next field group.")
                    if not wait_for_recovery(heartbeat, events):
                        events.write("cycle_stopped", field_group=name, reason="recovery_timeout")
                        events.cycle = None
                        return {"status": "recovery_timeout", "cycle": cycle, "field_group": name,
                                "cycles_requested": cycles, "cycles_completed": completed_cycles,
                                "frames_sent": total_sent, "excluded_groups": sorted(excluded),
                                "observations": observations}
            elif status not in CONTINUE_STATUSES:
                events.write("cycle_stopped", field_group=name, reason=status)
                events.cycle = None
                return {"status": status, "cycle": cycle, "field_group": name,
                        "cycles_requested": cycles, "cycles_completed": completed_cycles,
                        "frames_sent": total_sent, "excluded_groups": sorted(excluded),
                        "observations": observations}
        completed_cycles = cycle
        events.write("cycle_complete", excluded_groups=sorted(excluded), frames_sent=total_sent)
        note(f"Cycle {cycle}/{cycles} complete. {len(excluded)} group(s) excluded.", "success")
    events.cycle = None
    return {"status": "observed_losses" if observations else "no_failure",
            "cycles_requested": cycles, "cycles_completed": completed_cycles,
            "frames_sent": total_sent, "excluded_groups": sorted(excluded),
            "observations": observations}


def run_beta_menu(ap_mac, sta_mac, interface, ssid, family=None):
    from scapy.all import sendp
    try:
        config = json.loads(Path("src/config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Cannot load the saved target: {error}")
        return 2
    monitor = config.get("MONITOR_info", {})
    if monitor.get("MODE") != "heartbeat_beta":
        print("Heartbeat monitoring has not been configured. Starting the target setup wizard first.")
        from setup import main as setup_main
        if setup_main([]):
            return 2
        config = json.loads(Path("src/config.json").read_text(encoding="utf-8"))
        monitor = config.get("MONITOR_info", {})
    if monitor.get("MODE") != "heartbeat_beta":
        print("The setup wizard did not configure a heartbeat. Beta mode cannot start.")
        return 2
    try:
        target_ip = str(IPv4Address(config["STA_info"]["TARGETED_STA_IP_ADDRESS"]))
        ap_mac = config["AP_info"]["AP_MAC_ADDRESS"]
        sta_mac = config["STA_info"]["TARGETED_STA_MAC_ADDRESS"]
        interface = config["ATT_interface_info"]["ATTACKING_INTERFACE"]
        ssid = config["AP_info"]["AP_SSID"]
        port = int(monitor["PORT"])
        token = monitor["TOKEN"]
        if not 1024 <= port <= 65535 or not isinstance(token, str) or not token:
            raise ValueError("invalid saved heartbeat settings")
    except (ValueError, KeyError, TypeError) as error:
        print(f"Invalid saved beta target: {error}. Run setup again.")
        return 2
    screen("Heartbeat fuzzing", "Frames are sent in batches, then the station is observed.")
    details("Target and monitor", (("Network", ssid), ("AP", ap_mac), ("Station", sta_mac),
                                   ("Station IP", target_ip), ("Interface", interface),
                                   ("Heartbeat port", str(port))))
    while True:
        groups = choose_generators(ap_mac, sta_mac, interface, ssid, family=family)
        if not groups:
            return 2
        section("Field groups", "The selected frame subtype will be tested across all fields.")
        for index, (name, _) in enumerate(groups, 1):
            print(f"  {index}. {name}")
        note("Small batches make a detected heartbeat loss easier to trace to its frames.")
        section("Run size", "Set the batch, per-cycle frame budget, and number of full cycles.")
        try:
            batch_size, max_frames, cycles = choose_run_size(len(groups))
        except MenuBack:
            continue
        break
    heartbeat = HeartbeatServer(target_ip, port, token)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    events = EventLog(Path("Logs") / f"beta-{stamp}-{secrets.token_hex(3)}.jsonl")
    events.write("session", ap_mac=ap_mac, sta_mac=sta_mac, target_ip=target_ip,
                 interface=interface, field_groups=[name for name, _ in groups],
                 max_frames_per_cycle=max_frames, batch_size=batch_size, cycles_requested=cycles)
    try:
        heartbeat.start()
        details("Ready check", (("Open on station", f"http://{local_ipv4_for_target(target_ip)}:{port}/"),
                                ("Frames per cycle", str(max_frames)), ("Frames per batch", str(batch_size)),
                                ("Fuzzing cycles", str(cycles))))
        note("Waiting up to 30s for three heartbeats before sending frames.")
        note(f"Each field group has a {SETTLE_SECONDS:g}s pause after each batch and a {INTER_GROUP_WASHOUT_SECONDS:g}s final observation.")
        result = run_fuzz_cycles(heartbeat, sendp, groups, interface, events,
                                 batch_size=batch_size, max_frames=max_frames, cycles=cycles)
        events.write("session_result", **result)
        details("Run summary", (("Result", result["status"]),
                                ("Cycles completed", f"{result['cycles_completed']}/{cycles}"),
                                ("Frames sent", str(result["frames_sent"])),
                                ("Observed losses", str(len(result["observations"]))),
                                ("Excluded groups", ", ".join(result["excluded_groups"]) or "none")))
        note(f"Event log: {events.path}",
             "success" if result["status"] in ("no_failure", "observed_losses") else "warning")
        return 0 if result["status"] in ("no_failure", "observed_losses") else 2
    except (OSError, ValueError, RuntimeError, KeyError, IndexError, subprocess.CalledProcessError) as error:
        events.write("error", detail=str(error))
        note(f"Run stopped: {error}. Event log: {events.path}", "error")
        return 2
    except KeyboardInterrupt:
        events.write("interrupted")
        print(f"Beta run stopped. Event log: {events.path}")
        return 130
    finally:
        heartbeat.stop()
        events.close()
