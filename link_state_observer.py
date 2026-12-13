"""Read-only AP/STA link-state estimate from an existing 802.11 capture.

No interface is opened and no frame is transmitted. Scapy is imported only
when a capture is read; the inference core accepts normalized observations.
"""

import argparse
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
import re


MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)
IE_NAMES = {0: "SSID", 1: "supported_rates", 45: "HT_capabilities",
            48: "RSN", 50: "extended_rates", 191: "VHT_capabilities",
            255: "extension"}
MAX_PAIR_EVIDENCE = 64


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
        record = {key: item[key] for key in ("time", "kind", "source", "receiver", "status", "frame_sha256")
                  if key in item}
        if kind == "authentication_response" and item.get("status") == 0 and state not in ("associated_security_unresolved",):
            state, confidence = "authenticated", "medium"
            evidence.append({**record, "interpretation": "successful authentication response observed"})
        elif kind in ("association_response", "reassociation_response") and item.get("status") == 0:
            state, confidence = "associated_security_unresolved", "medium"
            evidence.append({**record, "interpretation": "successful association response observed; security completion unknown"})
        elif kind in ("data", "eapol") and state in ("unknown", "authenticated"):
            state, confidence = "associated_security_unresolved", "low"
            evidence.append({**record, "interpretation": "pair traffic observed; association history and security state not captured"})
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
        from scapy.all import Dot11, Dot11Auth, Dot11AssoResp, Dot11ReassoResp, EAPOL, PcapReader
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
                if frame.subtype == 11 and packet.haslayer(Dot11Auth):
                    if source == ap:
                        kind, status = "authentication_response", int(packet[Dot11Auth].status)
                    elif source == sta:
                        kind = "authentication_request"
                elif frame.subtype == 1 and source == ap and packet.haslayer(Dot11AssoResp):
                    kind, status = "association_response", int(packet[Dot11AssoResp].status)
                elif frame.subtype == 3 and source == ap and packet.haslayer(Dot11ReassoResp):
                    kind, status = "reassociation_response", int(packet[Dot11ReassoResp].status)
                elif frame.subtype == 0 and source == sta:
                    kind = "association_request"
                elif frame.subtype == 2 and source == sta:
                    kind = "reassociation_request"
                elif frame.subtype == 12:
                    kind = "deauthentication"
                elif frame.subtype == 10:
                    kind = "disassociation"
                elif frame.subtype == 13:
                    kind = "action"
            elif frame.type == 2 and (int(frame.FCfield) & 0x3) in (1, 2):
                kind = "eapol" if packet.haslayer(EAPOL) else "data"
            if kind:
                item = {"time": float(packet.time), "kind": kind, "source": source,
                        "receiver": dest, "frame_sha256": sha256(bytes(frame)).hexdigest()}
                if status is not None:
                    item["status"] = status
                yield item


def rsn_capabilities(info):
    """Read MFPR/MFPC from a complete RSN element; never guess on truncation."""
    info = bytes(info)
    offset = 0

    def take(size):
        nonlocal offset
        if offset + size > len(info):
            raise ValueError("truncated RSN element")
        value = info[offset:offset + size]
        offset += size
        return value

    try:
        version = int.from_bytes(take(2), "little")
        if version != 1:
            return {"status": "unsupported_version", "pmf_capable": None, "pmf_required": None}
        take(4)  # Group cipher suite
        pairwise_count = int.from_bytes(take(2), "little")
        take(4 * pairwise_count)
        akm_count = int.from_bytes(take(2), "little")
        take(4 * akm_count)
        capabilities = int.from_bytes(take(2), "little")
    except ValueError:
        return {"status": "truncated", "pmf_capable": None, "pmf_required": None}
    return {"status": "parsed", "pmf_capable": bool(capabilities & (1 << 7)),
            "pmf_required": bool(capabilities & (1 << 6))}


def target_profile_from_pcap(path, ap, sta):
    """Summarize advertised capabilities from the selected BSSID and STA.

    AP advertisements and STA association requests are kept separate. Their
    presence does not establish that a capability was negotiated for this link.
    """
    try:
        from scapy.all import Dot11, Dot11Elt, PcapReader
    except ImportError as exc:
        raise RuntimeError("Scapy is required to read captures; install project requirements") from exc
    ap, sta = normalize_mac(ap), normalize_mac(sta)
    groups = {"ap_advertisements": {}, "sta_association_requests": {}}
    counts = {"ap_beacons": 0, "ap_probe_responses": 0,
              "sta_association_requests": 0, "sta_reassociation_requests": 0}
    with PcapReader(str(path)) as packets:
        for packet in packets:
            if not packet.haslayer(Dot11):
                continue
            frame = packet[Dot11]
            source = (frame.addr2 or "").lower()
            destination = (frame.addr1 or "").lower()
            bssid = (frame.addr3 or "").lower()
            if frame.type != 0 or bssid != ap:
                continue
            if source == ap and frame.subtype in (8, 5):
                group = "ap_advertisements"
                kind = "beacon" if frame.subtype == 8 else "probe_response"
                counts["ap_beacons" if frame.subtype == 8 else "ap_probe_responses"] += 1
            elif source == sta and destination == ap and frame.subtype in (0, 2):
                group = "sta_association_requests"
                kind = "association_request" if frame.subtype == 0 else "reassociation_request"
                counts["sta_association_requests" if frame.subtype == 0 else "sta_reassociation_requests"] += 1
            else:
                continue
            elements = {}
            element = packet.getlayer(Dot11Elt)
            while isinstance(element, Dot11Elt):
                elements.setdefault(int(element.ID), bytes(element.info))
                element = element.payload
            rsn = (rsn_capabilities(elements[48]) if 48 in elements else
                   {"status": "not_observed", "pmf_capable": None, "pmf_required": None})
            ie_ids = sorted(elements)
            signature = (kind, tuple(ie_ids), elements.get(48))
            if signature not in groups[group]:
                groups[group][signature] = {
                    "kind": kind,
                    "ie_ids": ie_ids,
                    "named_ies": [IE_NAMES[ie] for ie in ie_ids if ie in IE_NAMES],
                    "rsn": rsn,
                    "evidence": {"time": float(packet.time), "source": source,
                                 "frame_sha256": sha256(bytes(frame)).hexdigest()},
                }
    pair_counts = {}
    pair_first_seen = None
    pair_last_seen = None
    pair_evidence = deque(maxlen=MAX_PAIR_EVIDENCE)
    pair_non_data_events = 0
    for item in observations_from_pcap(path, ap, sta):
        kind = item["kind"]
        pair_counts[kind] = pair_counts.get(kind, 0) + 1
        pair_first_seen = item["time"] if pair_first_seen is None else min(pair_first_seen, item["time"])
        pair_last_seen = item["time"] if pair_last_seen is None else max(pair_last_seen, item["time"])
        if kind != "data":
            pair_non_data_events += 1
            pair_evidence.append(item)
    return {
        "format": 1,
        "ap_advertisements": list(groups["ap_advertisements"].values()),
        "sta_association_requests": list(groups["sta_association_requests"].values()),
        "counts": counts,
        "pair_event_counts": pair_counts,
        "pair_first_seen": pair_first_seen,
        "pair_last_seen": pair_last_seen,
        "pair_evidence": list(pair_evidence),
        "pair_evidence_omitted": pair_non_data_events - len(pair_evidence),
        "negotiated_pmf": "unknown",
        "limits": ["advertised capabilities do not prove negotiation",
                   "missing association frames leave STA capabilities unknown"],
    }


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
