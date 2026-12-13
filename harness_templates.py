"""Offline field templates and consistency checks for proposed 802.11 sequences."""


FRAME_FIELDS = {
    "beacon_or_probe_response": ("capability_information", "ssid", "supported_rates", "security_ies"),
    "authentication_request": ("authentication_algorithm", "transaction_sequence"),
    "authentication_response": ("authentication_algorithm", "transaction_sequence", "status_code"),
    "association_request": ("capability_information", "listen_interval", "ssid", "supported_rates", "security_ies"),
    "association_response": ("capability_information", "status_code", "association_id"),
    "data": ("payload", "protection_state", "sequence_control"),
}


def enrich_harness(harness, report):
    """Annotate plans; no packet bytes or radio operations are produced."""
    target = harness["target"]
    ap, sta = target["ap"], target["sta"]
    profile = report["target_profile"]
    ap_ies = sorted({ie for adv in profile.get("ap_advertisements", [])
                     for ie in adv.get("ie_ids", []) if isinstance(ie, int)})
    sta_ies = sorted({ie for req in profile.get("sta_association_requests", [])
                      for ie in req.get("ie_ids", []) if isinstance(ie, int)})
    for seed in harness["seeds"]:
        blockers = []
        if not seed["steps"]:
            blockers.append("No frame steps were proposed")
        if seed["id"] == "discovery_to_association" and report.get("state") == "associated_security_unresolved":
            blockers.append("A connection path cannot be replayed against an apparently active link without a fresh connection event")
        for step in seed["steps"]:
            kind = step["frame"]
            step["role"] = ("ap" if step["sender"] == ap else
                            "sta" if step["sender"] == sta else "unknown")
            step["fields"] = {name: {"status": "unknown", "value": None}
                              for name in FRAME_FIELDS.get(kind, ())}
            step["timing"] = {"order": "after_previous_step", "delay_ms": None,
                              "status": "unresolved"}
            step["expected_observation"] = {
                "authentication_request": "authentication_response",
                "association_request": "association_response",
                "data": "pair_data_or_ack",
            }.get(kind)
            if kind == "beacon_or_probe_response" and ap_ies:
                step["fields"]["advertised_ie_ids"] = {"status": "observed_ap_advertisement",
                                                        "value": ap_ies}
            if kind == "association_request" and sta_ies:
                step["fields"]["observed_sta_ie_ids"] = {"status": "observed_sta_request",
                                                       "value": sta_ies}
            if kind not in FRAME_FIELDS:
                blockers.append(f"No template exists for {kind}")
            if step["role"] == "ap":
                blockers.append(f"{kind} is AP-origin and is observation-only for this station-side plan")
            if kind == "data":
                blockers.append("Data frame protection and payload are unresolved")
            if any(field["status"] == "unknown" for field in step["fields"].values()):
                blockers.append(f"{kind} has unresolved fields")
            if step["timing"]["status"] == "unresolved":
                blockers.append(f"{kind} has unresolved timing")
        seed["validation"] = {"status": "blocked" if blockers else "review_required",
                              "blockers": list(dict.fromkeys(blockers))}
        seed["ready_for_transmission"] = False
    harness["template_format"] = 1
    harness["validation"] = {"status": "planning_only", "transmission_enabled": False,
                             "seed_count": len(harness["seeds"])}
    return harness
