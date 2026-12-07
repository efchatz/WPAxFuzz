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

The default container command rescans and asks you to choose the AP, channel, and STA on every launch. To reuse an existing configuration without rescanning, run `docker compose run --rm wpaxfuzz python3 fuzz.py` explicitly. Manual entry is available only through `setup.py --manual`.

The aliveness monitor uses ICMP echo replies. If the target does not answer ping, it cannot establish whether a missing reply means firewall filtering or lost connectivity. For a Windows target that you control, allow ICMPv4 echo requests from the Kali VM's IP on the appropriate firewall profile. A target running on the VM host can also produce misleading connectivity results; use a separate physical target for disruption measurements.

## Heartbeat replay beta

Run the interactive setup wizard (`docker compose run --rm setup`) first. Select the AP, channel, STA, and STA IPv4 address, then accept heartbeat monitoring when prompted. The wizard starts a temporary heartbeat server, prints its local URL, and asks you to open that page on the selected STA. It saves the selected AP, STA, IP, port, and heartbeat token only after three heartbeats verify the target path. Keep the page visible after setup; it reconnects when fuzzing starts. If verification fails, the wizard does not save that target configuration.

Start the saved configuration with `docker compose run --rm wpaxfuzz python3 fuzz.py`. The first menu shows the saved AP and STA and offers to reuse them or run the setup wizard for a different target. When heartbeat monitoring is saved, the Management, Control, and Data menu choices use heartbeat batches and replay automatically; the separate causal fuzzing choice remains available. Choose a frame subtype and the runner tests its field groups. No frames are sent until three fresh heartbeats establish the run's baseline. The target must retain the saved IPv4 address and be able to reach Kali's LAN address on the configured port. Configurations without heartbeat monitoring continue to use legacy ping/deauth monitoring.

Beta sends bounded batches and records each completed send, including the frame bytes and monotonic timestamp, in `Logs/beta-*.jsonl`. After three missed health observations it stops discovery sends, saves a timed candidate set, waits for recovery, replays the full set, then tries smaller groups and repeats any reduced candidate twice. A result of `reproduced_single_frame` means that one frame repeatedly coincided with heartbeat loss; it does not prove a Wi-Fi disassociation or that the frame was accepted by the STA. If the heartbeat does not recover or the full set does not reproduce, the log keeps the candidates with an inconclusive result. Browser background throttling and application failure can interrupt heartbeats without a Wi-Fi disconnect.
The beta menu prints the selected AP and STA, asks for a frame subtype, then tests all supported field groups for that subtype in order. The maximum discovery-frame count is shared across those groups; each group is identified in the event log and has its own health baseline and candidate set. Beta reports heartbeat readiness and progress after every batch. Each batch has a four-second observation pause, so the total run time depends on the number of groups and batches. Beta records each completed send, including the frame bytes and monotonic timestamp, in `Logs/beta-*.jsonl`. After three missed health observations it stops discovery sends, saves a timed candidate set, waits for recovery, replays the full set, then tries smaller groups and repeats any reduced candidate twice. A result of `reproduced_single_frame` means that one frame repeatedly coincided with heartbeat loss; it does not prove a Wi-Fi disassociation or that the frame was accepted by the STA. If the heartbeat does not recover or the full set does not reproduce, the log keeps the candidates with an inconclusive result. Browser background throttling and application failure can interrupt heartbeats without a Wi-Fi disconnect.

The Compose services use the host network namespace and grant `NET_ADMIN` and `NET_RAW` so Scapy and wireless utilities can access the host interface. Run them only on a host and network you control. Both services mount the local configuration for writing so runtime discovery can update it. `Logs/` is mounted for persistent output. The image does not include either directory's contents.

If the interface cannot be accessed with these capabilities, check the host's driver and container runtime permissions. Some setups require `--privileged`; use that only when the narrower capabilities have been ruled out.
