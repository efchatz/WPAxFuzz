"""Read-only AP/STA link-state estimate from an existing 802.11 capture.

No interface is opened and no frame is transmitted. Scapy is imported only
when a capture is read; the inference core accepts normalized observations.
"""

import argparse
import json
from pathlib import Path
import re


MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)


def normalize_mac(value):
    value = value.lower()
    if not MAC.fullmatch(value):
        raise ValueError(f"invalid MAC address: {value}")
    return value


def estimate(observations, ap, sta):
    """Estimate state from ordered pair-specific observations, preserving evidence."""
    ap, sta = normalize_mac(ap), normalize_mac(sta)
    if ap == sta:
        raise ValueError("AP and STA must differ")
    state, confidence = "unknown", "none"
    evidence = []
    counts = {}
    for item in observations:
        kind = item["kind"]
        counts[kind] = counts.get(kind, 0) + 1
        record = {key: item[key] for key in ("time", "kind", "source", "status") if key in item}
        if kind == "authentication_response" and item.get("status") == 0 and state not in ("associated_security_unresolved",):
            state, confidence = "authenticated", "medium"
            evidence.append({**record, "interpretation": "successful authentication response observed"})
        elif kind in ("association_response", "reassociation_response") and item.get("status") == 0:
            state, confidence = "associated_security_unresolved", "medium"
            evidence.append({**record, "interpretation": "successful association response observed; security completion unknown"})
        elif kind == "data" and state in ("unknown", "authenticated"):
            state, confidence = "associated_security_unresolved", "low"
            evidence.append({**record, "interpretation": "pair data observed; association history and security state not captured"})
        elif kind in ("deauthentication", "disassociation"):
            evidence.append({**record, "interpretation": "notification observed; acceptance and resulting state unverified"})
        elif kind in ("authentication_response", "association_response", "reassociation_response"):
            evidence.append({**record, "interpretation": "non-success response observed; no transition inferred"})
    return {"format": 1, "ap": ap, "sta": sta, "state": state,
            "confidence": confidence, "observations": sum(counts.values()),
            "counts": counts, "evidence": evidence,
            "limits": ["passive capture may miss frames", "observed frames do not prove peer acceptance",
                       "State 3 versus State 4 cannot be established from these observations"]}


def observations_from_pcap(path, ap, sta):
    """Yield pair-specific frame metadata from a saved pcap or pcapng file."""
    try:
        from scapy.all import Dot11, Dot11Auth, Dot11AssoResp, Dot11ReassoResp, PcapReader
    except ImportError as exc:
        raise RuntimeError("Scapy is required to read captures; install project requirements") from exc
    ap, sta = normalize_mac(ap), normalize_mac(sta)
    with PcapReader(str(path)) as packets:
        for packet in packets:
            if not packet.haslayer(Dot11):
                continue
            frame = packet[Dot11]
            source = (frame.addr2 or "").lower()
            dest = (frame.addr1 or "").lower()
            bssid = (frame.addr3 or "").lower()
            if {source, dest} != {ap, sta}:
                continue
            kind, status = None, None
            if frame.type == 0:
                if bssid != ap:
                    continue
                if frame.subtype == 11 and source == ap and packet.haslayer(Dot11Auth):
                    kind, status = "authentication_response", int(packet[Dot11Auth].status)
                elif frame.subtype == 1 and source == ap and packet.haslayer(Dot11AssoResp):
                    kind, status = "association_response", int(packet[Dot11AssoResp].status)
                elif frame.subtype == 3 and source == ap and packet.haslayer(Dot11ReassoResp):
                    kind, status = "reassociation_response", int(packet[Dot11ReassoResp].status)
                elif frame.subtype == 12:
                    kind = "deauthentication"
                elif frame.subtype == 10:
                    kind = "disassociation"
            elif frame.type == 2 and (int(frame.FCfield) & 0x3) in (1, 2):
                kind = "data"
            if kind:
                item = {"time": float(packet.time), "kind": kind, "source": source}
                if status is not None:
                    item["status"] = status
                yield item


def main(argv=None):
    parser = argparse.ArgumentParser(description="Estimate AP/STA link state from a saved capture")
    parser.add_argument("capture", type=Path, help="existing pcap or pcapng file")
    parser.add_argument("--ap", required=True, help="AP BSSID/MAC")
    parser.add_argument("--sta", required=True, help="selected station MAC")
    args = parser.parse_args(argv)
    if not args.capture.is_file():
        parser.error(f"capture not found: {args.capture}")
    try:
        result = estimate(observations_from_pcap(args.capture, args.ap, args.sta), args.ap, args.sta)
    except (ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
