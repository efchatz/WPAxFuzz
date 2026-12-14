"""Offline field templates and consistency checks for proposed 802.11 sequences."""


FRAME_FIELDS = {
    "probe_request": ("ssid", "supported_rates", "transmitter_address", "sequence_control"),
    "rts": ("receiver_address", "transmitter_address", "duration"),
    "qos_null_data": ("power_management_bit", "qos_tid", "protection_state", "sequence_control"),
    "association_request": ("capability_information", "listen_interval", "ssid", "supported_rates", "security_ies"),
}

# These are candidate domains, not chosen values or a valid baseline frame.
MUTATION_DOMAINS = {
    "authentication_algorithm": {"type": "uint16", "min": 0, "max": 65535},
    "transaction_sequence": {"type": "uint16", "min": 0, "max": 65535},
    "capability_information": {"type": "uint16", "min": 0, "max": 65535},
    "listen_interval": {"type": "uint16", "min": 0, "max": 65535},
    "duration": {"type": "uint16", "min": 0, "max": 65535},
    "power_management_bit": {"type": "bit", "values": [0, 1]},
    "qos_tid": {"type": "uint4", "min": 0, "max": 15},
    "sequence_control": {"type": "uint16", "min": 0, "max": 65535},
}


def enrich_harness(harness, report):
    """Annotate plans; no packet bytes or radio operations are produced."""
    target = harness["target"]
    ap, sta = target["ap"], target["sta"]
    profile = report["target_profile"]
    sta_ies = sorted({ie for req in profile.get("sta_association_requests", [])
                      for ie in req.get("ie_ids", []) if isinstance(ie, int)})
    for seed in harness["seeds"]:
        blockers = []
        if not seed["steps"]:
            blockers.append("No station-side candidate frames were proposed")
        if seed["id"] == "active_link_target_side":
            blockers.append("Selected STA transmission requires control of that STA and valid security context")
        if seed["id"] == "authenticated_association_path":
            blockers.append("Association is a connection step, not a DoS finding candidate")
        if seed["required_state"] and not set(seed["required_state"]).intersection(
            harness["observed_state"]["candidates"]
        ):
            blockers.append("Required state conflicts with the observed state candidates")
        for index, step in enumerate(seed["steps"]):
            kind = step["frame"]
            step["role"] = ("ap" if step["sender"] == ap else
                            "sta" if step["sender"] == sta else
                            "fuzzer" if step["sender"] == "fuzzer" else "unknown")
            step["fields"] = {
                name: ({"status": "fuzz_variable", "value": None,
                        "domain": MUTATION_DOMAINS[name]} if name in MUTATION_DOMAINS else
                       {"status": "unknown_required", "value": None})
                for name in FRAME_FIELDS.get(kind, ())
            }
            step["timing"] = {"order": "start" if index == 0 else "after_expected_observation",
                              "delay_ms": None, "status": "unresolved"}
            if index:
                step["timing"]["after_observation"] = seed["expected_observations"][index - 1]["frame"]
            step["expected_observation"] = {
                "association_request": "association_response",
                "probe_request": "probe_response_or_no_response",
                "rts": "cts_or_no_response",
                "qos_null_data": "ack_or_no_response",
            }.get(kind)
            if kind == "probe_request":
                step["fields"]["ssid"] = {"status": "standard_baseline", "value": "wildcard"}
            if kind == "rts":
                step["fields"]["receiver_address"] = {"status": "target_config", "value": ap}
            if kind == "association_request" and sta_ies:
                step["fields"]["observed_sta_ie_ids"] = {"status": "observed_sta_request",
                                                       "value": sta_ies}
            if kind not in FRAME_FIELDS:
                blockers.append(f"No template exists for {kind}")
            if step["role"] == "ap":
                blockers.append(f"{kind} is AP-origin and is observation-only for this station-side plan")
            if step["role"] == "unknown":
                blockers.append(f"{kind} has no supported transmitter role")
            if step["role"] == "fuzzer":
                blockers.append(f"{kind} needs the fuzzer radio's transmitter address")
            if kind == "qos_null_data":
                blockers.append("QoS Null protection state cannot be inferred from pair data alone")
            if any(field["status"] == "unknown_required" for field in step["fields"].values()):
                blockers.append(f"{kind} has unknown required fields")
            if any(field["status"] == "fuzz_variable" for field in step["fields"].values()):
                blockers.append(f"{kind} needs a valid baseline before varying fuzz fields")
            if step["timing"]["status"] == "unresolved":
                blockers.append(f"{kind} has unresolved timing")
        seed["validation"] = {"status": "blocked" if blockers else "review_required",
                              "blockers": list(dict.fromkeys(blockers))}
        seed["baseline"] = {"status": "incomplete" if blockers else "review_required",
                            "source": "standards_constrained_template",
                            "packet_bytes_available": False}
        seed.setdefault("lineage", {"generation": 0, "parent": None, "mutation": None})
        seed["allowed_refinements"] = ["insert_frame", "remove_frame", "reorder_frame",
                                       "repeat_frame", "change_frame_family", "mutate_field",
                                       "change_timing"]
        seed["ready_for_transmission"] = False
    harness["template_format"] = 2
    harness["validation"] = {"status": "planning_only", "transmission_enabled": False,
                             "seed_count": len(harness["seeds"])}
    return harness
