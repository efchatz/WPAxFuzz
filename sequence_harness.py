"""Deterministic, non-transmitting sequence plans from a saved link report."""

from datetime import datetime, timezone
from hashlib import sha256
import json

from link_state_observer import normalize_mac
from harness_templates import enrich_harness
from local_harness_agent import run_local_agent


def _step(kind, sender, receiver, *, observed, evidence=None):
    result = {"frame": kind, "sender": sender, "receiver": receiver,
              "observed": observed}
    if evidence:
        result["evidence"] = evidence
    return result


def build_initial_harness(report, *, use_local_agent=False):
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

    context = []
    if data_evidence:
        context.append(_step(data_evidence["kind"], data_evidence.get("source", sta),
                             data_evidence.get("receiver", ap), observed=True,
                             evidence=data_evidence.get("frame_sha256")))
    if ap_evidence:
        context.append(_step("ap_advertisement", ap, "broadcast_or_sta", observed=True,
                             evidence=ap_evidence.get("frame_sha256")))

    seeds = []
    active = report.get("state") == "associated_security_unresolved" and bool(
        counts.get("data", 0) or counts.get("eapol", 0) or counts.get("association_response", 0)
    )
    if active:
        # A separate monitor-mode radio has no evidence that it can send valid
        # protected traffic as the selected STA. Keep those actions gated.
        seeds.append({
            "id": "active_link_cross_family",
            "purpose": "Test whether ordinary preassociation management and control exchanges perturb the active pair",
            "hypothesis": "The selected STA should remain connected; a repeatable loss would be unexpected",
            "required_state": ["S3", "S4"], "disconnect_expectation": "unexpected",
            "context": context,
            "steps": [_step("probe_request", "fuzzer", ap, observed=False),
                      _step("rts", "fuzzer", ap, observed=False),
                      _step("probe_request", "fuzzer", ap, observed=False)],
            "expected_observations": [
                {"after_step": 0, **_step("probe_response", ap, "fuzzer", observed=False)},
                {"after_step": 1, **_step("cts", ap, "fuzzer", observed=False)},
                {"after_step": 2, **_step("probe_response", ap, "fuzzer", observed=False)},
            ],
            "assumptions": ["The link is associated; controlled-port state remains unknown",
                            "Responses to a separate fuzzer radio do not prove a change in the selected STA"],
            "ready_for_transmission": False,
        })
        seeds.append({
            "id": "active_link_target_side",
            "purpose": "Plan an in-state data/control exchange for a target-controlled transmitter",
            "hypothesis": "The selected STA should remain connected; a repeatable loss would be unexpected",
            "required_state": ["S3", "S4"], "disconnect_expectation": "unexpected",
            "context": context,
            "steps": [_step("qos_null_data", sta, ap, observed=False),
                      _step("rts", sta, ap, observed=False),
                      _step("qos_null_data", sta, ap, observed=False)],
            "expected_observations": [
                {"after_step": 0, **_step("ack", ap, sta, observed=False)},
                {"after_step": 1, **_step("cts", ap, sta, observed=False)},
                {"after_step": 2, **_step("ack", ap, sta, observed=False)},
            ],
            "assumptions": ["Target-side transmission requires control of the selected STA and valid link context",
                            "Protected data cannot be synthesized from a passive capture"],
            "ready_for_transmission": False,
        })
    elif report.get("state") == "authenticated" and advertisements:
        seeds.append({
            "id": "authenticated_association_path",
            "purpose": "Plan a connection step only while association is unconfirmed",
            "hypothesis": "Successful association is expected to improve connectivity, not disrupt it",
            "required_state": ["S2"], "disconnect_expectation": "not_a_dos_candidate",
            "context": context,
            "steps": [_step("association_request", sta, ap, observed=bool(requests),
                            evidence=assoc_evidence.get("frame_sha256") if assoc_evidence else None)],
            "expected_observations": [
                {"after_step": 0, **_step("association_response", ap, sta,
                    observed=bool(counts.get("association_response")))},
            ],
            "assumptions": ["Authenticated state is inferred from incomplete passive evidence"],
            "ready_for_transmission": False,
        })
    else:
        seeds.append({
            "id": "state_evidence_needed", "purpose": "Collect enough evidence to choose a state-compatible sequence",
            "hypothesis": "No disconnection hypothesis is defensible from this capture",
            "required_state": [], "disconnect_expectation": "not_a_dos_candidate",
            "context": context, "steps": [], "expected_observations": [],
            "assumptions": ["The selected pair's association state is unresolved"],
            "ready_for_transmission": False,
        })

    report_hash = sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    harness = {
        "format": 1,
        "kind": "initial_sequence_harness",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_report_sha256": report_hash,
        "target": {"ap": ap, "sta": sta, "channel": str(report.get("channel", "unknown"))},
        "observed_state": {"value": report.get("state", "unknown"),
                           "confidence": report.get("confidence", "none"),
                           "candidates": (["S3", "S4"] if active else
                                          ["S2", "S3", "S4"] if report.get("state") == "authenticated" else
                                          ["S1", "S2", "S3", "S4"])},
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
    if use_local_agent:
        harness = run_local_agent(report, harness)
    else:
        harness["agent"] = {"backend": "rule_catalog", "status": "deterministic"}
    return enrich_harness(harness, report)
