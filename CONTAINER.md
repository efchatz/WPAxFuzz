# Running WPAxFuzz in a container

Use a Linux host with a Wi-Fi adapter that supports monitor mode. Docker Desktop on Windows or macOS does not pass a physical Wi-Fi interface into a Linux container for raw 802.11 frame injection.

1. Connect the Wi-Fi adapter to the Linux host. The antenna itself attaches to an adapter; it is not a USB device. On the host, put the adapter in monitor mode, following `README.md`.
2. Build the image and run the interactive setup. The passive scan changes channels and lists beaconing APs, their BSSIDs, SSIDs, and advertised channels, plus observed station MACs. Unsupported channels are skipped. Confirm that the station belongs to your target network before selecting it. You can enter values manually if the scan cannot see them. Use `--channels 1,6,11` or `--seconds 5` to narrow or lengthen the scan.

   ```sh
   docker compose build
   docker compose run --rm setup
   # For manual entry without a Wi-Fi interface:
   docker compose run --rm setup python3 setup.py --manual
   ```

3. On the host, set the adapter to the selected AP channel. The setup command records the channel but does not change it. Verify the interface and channel using `iw dev`.
4. Verify the configuration and run the offline tests:

   ```sh
   docker compose run --rm wpaxfuzz python3 fuzz.py --check-config
   docker compose run --rm wpaxfuzz python3 -m unittest discover -s tests -v
   ```

5. Run the interactive CLI:

   ```sh
   docker compose run --rm wpaxfuzz
   ```

The Compose services use the host network namespace and grant `NET_ADMIN` and `NET_RAW` so Scapy and wireless utilities can access the host interface. Run them only on a host and network you control. Setup mounts the local configuration for writing; the fuzzer mounts it read-only. `Logs/` is mounted for persistent output. The image does not include either directory's contents.

If the interface cannot be accessed with these capabilities, check the host's driver and container runtime permissions. Some setups require `--privileged`; use that only when the narrower capabilities have been ruled out.
