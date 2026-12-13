"""Deterministic, non-transmitting sequence plans from a saved link report."""

from datetime import datetime, timezone
from hashlib import sha256
import json

from link_state_observer import normalize_mac
from harness_templates import enrich_harness


def _step(kind, sender, receiver, *, observed, evidence=None):
    result = {"frame": kind, "sender": sender, "receiver": receiver,
              "observed": observed}
    if evidence:
        result["evidence"] = evidence
    return result


def build_initial_harness(report):
    """Return a bounded plan; never construct or transmit 802.11 packets."""
    if report.get("format") != 1 or not isinstance(report.get("target_profile"), dict):
        raise ValueError("a format-1 observation report with target_profile is required")
    ap, sta = normalize_mac(report["ap"]), normalize_mac(report["sta"])
    if ap == sta:
        raise ValueError("AP and STA must differ")
    profile = report["target_profile"]
    counts = profile.get("pair_event_counts", {})
    if not isinstance(counts, dict):
        raise ValueError("invalid pair event counts")
    advertisements = profile.get("ap_advertisements", [])
    requests = profile.get("sta_association_requests", [])
    data_evidence = next((item for item in report.get("evidence", [])
                          if item.get("kind") in ("data", "eapol")), None)
    ap_evidence = next((item.get("evidence") for item in advertisements
                        if item.get("kind") in ("beacon", "probe_response")), None)
    assoc_evidence = next((item.get("evidence") for item in requests), None)

    seeds = []
    if counts.get("data", 0) or counts.get("eapol", 0):
        seeds.append({
            "id": "observed_link_continuity",
            "purpose": "Document the active link as a baseline for later sequence work",
            "context": [_step("data", data_evidence.get("source", sta) if data_evidence else sta,
                              data_evidence.get("receiver", ap) if data_evidence else ap, observed=True,
                              evidence=data_evidence.get("frame_sha256") if data_evidence else None)],
            "steps": [],
            "expected_observations": [],
            "assumptions": ["The capture does not establish association history or security completion"],
            "ready_for_transmission": False,
        })
    if advertisements:
        seeds.append({
            "id": "discovery_to_association",
            "purpose": "Review the standard connection path against the selected AP's advertisements",
            "context": [_step("beacon_or_probe_response", ap, "broadcast_or_sta", observed=True,
                              evidence=ap_evidence.get("frame_sha256") if ap_evidence else None)],
            "steps": [
                _step("authentication_request", sta, ap,
                      observed=bool(counts.get("authentication_request"))),
                _step("association_request", sta, ap, observed=bool(requests),
                      evidence=assoc_evidence.get("frame_sha256") if assoc_evidence else None),
            ],
            "expected_observations": [
                {"after_step": 0, **_step("authentication_response", ap, sta,
                    observed=bool(counts.get("authentication_response")))},
                {"after_step": 1, **_step("association_response", ap, sta,
                    observed=bool(counts.get("association_response")))},
            ],
            "assumptions": ["Unobserved steps are protocol hypotheses, not captured frames",
                            "Authentication method and negotiated security are unresolved"],
            "ready_for_transmission": False,
        })
    if not seeds:
        seeds.append({"id": "insufficient_evidence", "purpose": "Collect more pair evidence",
                      "context": [], "steps": [], "expected_observations": [],
                      "assumptions": ["No usable pair or AP advertisement evidence was captured"],
                      "ready_for_transmission": False})

    report_hash = sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    harness = {
        "format": 1,
        "kind": "initial_sequence_harness",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_report_sha256": report_hash,
        "target": {"ap": ap, "sta": sta, "channel": str(report.get("channel", "unknown"))},
        "observed_state": {"value": report.get("state", "unknown"),
                           "confidence": report.get("confidence", "none")},
        "ap_capability_evidence": [{"kind": item.get("kind"),
                                    "ie_ids": item.get("ie_ids", []),
                                    "rsn": item.get("rsn", {}),
                                    "frame_sha256": item.get("evidence", {}).get("frame_sha256")}
                                   for item in advertisements[:8]],
        "seeds": seeds,
        "limits": ["Planning artifact only; no frames are built or sent",
                   "Observed frames do not prove peer acceptance",
                   "Missing association frames leave negotiated security unknown"],
    }
    return enrich_harness(harness, report)
