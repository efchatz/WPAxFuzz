# Running WPAxFuzz in a container

Use a Linux host with a Wi-Fi adapter that supports monitor mode. Docker Desktop on Windows or macOS does not pass a physical Wi-Fi interface into a Linux container for raw 802.11 frame injection.

1. Connect the Wi-Fi adapter to the Linux host. The antenna itself attaches to an adapter; it is not a USB device. On the host, put the adapter in monitor mode, following `README.md`.
2. Build the image and run interactive setup. The wizard first pings every usable IP on the routed local IPv4 subnet (up to 256 addresses) and reads the resulting IP/MAC neighbor entries. It then scans 2.4 and 5 GHz APs with `airodump-ng`. After you choose an AP, TShark captures 802.11 transmitter and receiver addresses on each observed channel with the same Wi-Fi name; the wizard lists stations with their actual AP MAC and channel. It saves the selected station's AP radio and channel. An additional `arp-scan` probe supplements the ping results. A ping reply is not required for an IP/MAC mapping: local ARP resolution can occur even when the device ignores ICMP. If the STA's IP is still missing, enter it from the device or router; the wizard checks for conflicting ARP mappings before saving. A failed radio scan or an empty AP/STA list stops setup without saving old targets. Use `--channels 1,6,11` to narrow the initial AP scan, or `--seconds 60` to give quiet clients more time to transmit. Passive scanning only lists stations heard during the scan; consult the router's client list if a device remains absent.

   ```sh
   docker compose build
   docker compose run --rm setup
   # For manual entry without a Wi-Fi interface:
   docker compose run --rm setup python3 setup.py --manual
   ```

3. Setup sets the monitor adapter to the selected AP channel. Verify the interface and channel using `iw dev`. Active ARP only works on the local link; an isolated or routed STA may require a manually confirmed IPv4 address.
4. Verify the configuration and run the offline tests:

   ```sh
   docker compose run --rm wpaxfuzz python3 fuzz.py --check-config
   docker compose run --rm wpaxfuzz python3 -m unittest discover -s tests -v
   ```

5. Run the interactive CLI:

   ```sh
   docker compose run --rm wpaxfuzz
   ```

The default container command opens the saved-target screen first. Choose **Use this target** or **Run the setup wizard for a different target**. The menus use numbered choices; Enter accepts a shown default, `b` goes back one menu level, and `q` quits. To force a fresh scan from the command line, run `docker compose run --rm wpaxfuzz python3 fuzz.py --discover`. Manual entry is available through `setup.py --manual`.

Option 6, **Sequence mode (beta)**, uses the AP and STA selected at startup. It makes a two-minute passive capture and saves `Logs/link-observation-*.pcapng` alongside a JSON report. The report separates AP advertisements from STA association requests, records the RSN/PMF information actually observed, and summarizes AP–STA management and EAPOL frames with timestamps, directions, and frame hashes. It checks the radio channel again at capture end. It also saves a `*-harness.json` planning artifact. When pair traffic suggests an active link, the planner produces state-compatible multi-frame management/control and target-side data/control hypotheses instead of a fresh authentication sequence. A local Ollama model may choose and reorder only actions from this state-aware catalog; its proposal is validated, and model failure falls back to the deterministic plan. The model receives compact counts and AP IE IDs, not the capture or MAC addresses. The report records whether the local agent was accepted or fell back. Each seed separates observed context, candidate frames, and expected AP observations, and labels whether a disconnect would be expected or unexpected. Candidate fields are marked as bounded fuzz variables or unknown required values; neither is silently filled with an arbitrary baseline. Target-side transmission remains blocked without control of that STA and valid security context. Timing placeholders and validation blockers show what remains unresolved. Missing frames leave the corresponding capability unknown; observed EAPOL or advertised PMF does not prove that the selected link completed security setup. The capture can include traffic from other devices on the channel. Observation sends no frames; the later bounded trial is opt-in.

For the optional local proposal agent, start the Ollama service in Kali with `sudo docker compose up -d ollama`, then download the small CPU-friendly model with `sudo docker compose exec ollama ollama pull qwen3:1.7b`. The model is stored in the `ollama-models` Docker volume. The service listens only on `127.0.0.1:11434` inside Kali; `WPAXFUZZ_AGENT_MODEL` can select another installed local model. Option 6 remains usable when Ollama is unavailable. The model is a general local model grounded by the cited, paraphrased rule pack in `agent_knowledge/`; it is not fine-tuned on the IEEE standard.

After option 6 saves its passive report and harness, it asks whether to start bounded sequence trials. Each trial requires the wizard's heartbeat configuration. It checks the selected channel, derives a fuzzer-origin probe baseline from the AP's captured supported rates and the radio's MAC, requires three healthy heartbeats, and observes a five-second no-transmission control. It then sends at most four frames from the selected fuzzer-origin sequence, records packet bytes and timestamps in `Logs/sequence-trial-*.jsonl`, and captures the short on-air window in a matching `.pcapng`. A missing heartbeat is logged as observed loss, not automatically a DoS finding. If the trial capture does not show the sent frames, the outcome is marked `transmission_unverified`. After a healthy result, the local agent receives feedback and writes a different `*-cycle-N-harness.json` proposal. After an observed heartbeat loss, the next plan repeats the same sequence for confirmation before mutation. The menu displays each result and proposed sequence, then waits for Enter before another bounded trial; `q` stops the session. A failed trial stops the loop. Target-side data sequences remain blocked because the monitor radio does not control the selected STA's security context.

The aliveness monitor uses ICMP echo replies. If the target does not answer ping, it cannot establish whether a missing reply means firewall filtering or lost connectivity. For a Windows target that you control, allow ICMPv4 echo requests from the Kali VM's IP on the appropriate firewall profile. A target running on the VM host can also produce misleading connectivity results; use a separate physical target for disruption measurements.

## Heartbeat monitoring

Run the interactive setup wizard (`docker compose run --rm setup`) first. Select the AP, channel, STA, and STA IPv4 address, then accept heartbeat monitoring when prompted. The wizard starts a temporary heartbeat server, prints its local URL, and asks you to open that page on the selected STA. It saves the selected AP, STA, IP, port, and heartbeat token only after three heartbeats verify the target path. Keep the page visible after setup; it reconnects when fuzzing starts. If verification fails, the wizard does not save that target configuration.

Start the saved configuration with `docker compose run --rm wpaxfuzz python3 fuzz.py`. The first menu shows the saved AP and STA and offers to reuse them or run the setup wizard for a different target. When heartbeat monitoring is saved, the Management, Control, and Data menu choices use heartbeat batches. Choose a frame subtype and the runner tests its field groups. No frames are sent until three fresh heartbeats establish the run's baseline. The target must retain the saved IPv4 address and be able to reach Kali's LAN address on the configured port. Configurations without heartbeat monitoring continue to use legacy ping/deauth monitoring.

Heartbeat mode tests every supported field group for the selected subtype in order. You must enter the total number of distinct frames per batch (1–32) and the number of fuzzing cycles (1–100). The maximum discovery-frame count is a **per-cycle** budget shared among active groups. Each batch has a four-second observation pause, and each group has a 15-second final observation period. The terminal shows progress after every batch and a summary after each cycle.

Each completed send is recorded with frame bytes and a timestamp in `Logs/beta-*.jsonl`. After three missed heartbeat checks, fuzzing logs an observed loss and the IDs of recent candidate frames, then moves to the next field group once the heartbeat recovers. Normal fuzzing does not replay frames or verify a DoS. Browser throttling or application failure can also interrupt heartbeats, so an observation is not proof of a Wi-Fi disassociation.

A cycle ends after every active field group has been tested. A field group with an observed heartbeat loss is excluded from **later** cycles; other groups continue in the current cycle. The per-cycle frame budget is redistributed among the remaining groups. If the heartbeat does not recover, the session stops rather than sending further frames to an unobservable target. The event log includes cycle numbers, observed losses, exclusions, and the final cycle count. DoS replay is a separate advanced menu option and is unchanged by this workflow.

The Compose services use the host network namespace and grant `NET_ADMIN` and `NET_RAW` so Scapy and wireless utilities can access the host interface. Run them only on a host and network you control. Both services mount `src/` so the wizard can create or update the local `src/config.json`. Git ignores that runtime file; `src/config.example.json` documents its shape. `Logs/` is mounted for persistent output. The image does not include the local configuration or log contents.

If the interface cannot be accessed with these capabilities, check the host's driver and container runtime permissions. Some setups require `--privileged`; use that only when the narrower capabilities have been ruled out.
