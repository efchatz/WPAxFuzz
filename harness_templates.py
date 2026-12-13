"""Offline field templates and consistency checks for proposed 802.11 sequences."""


FRAME_FIELDS = {
    "authentication_request": ("authentication_algorithm", "transaction_sequence"),
    "association_request": ("capability_information", "listen_interval", "ssid", "supported_rates", "security_ies"),
}

# These are candidate domains, not chosen values or a valid baseline frame.
MUTATION_DOMAINS = {
    "authentication_algorithm": {"type": "uint16", "min": 0, "max": 65535},
    "transaction_sequence": {"type": "uint16", "min": 0, "max": 65535},
    "capability_information": {"type": "uint16", "min": 0, "max": 65535},
    "listen_interval": {"type": "uint16", "min": 0, "max": 65535},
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
        if seed["id"] == "discovery_to_association" and report.get("state") == "associated_security_unresolved":
            blockers.append("A connection path cannot be replayed against an apparently active link without a fresh connection event")
        for index, step in enumerate(seed["steps"]):
            kind = step["frame"]
            step["role"] = ("ap" if step["sender"] == ap else
                            "sta" if step["sender"] == sta else "unknown")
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
                "authentication_request": "authentication_response",
                "association_request": "association_response",
            }.get(kind)
            if kind == "association_request" and sta_ies:
                step["fields"]["observed_sta_ie_ids"] = {"status": "observed_sta_request",
                                                       "value": sta_ies}
            if kind not in FRAME_FIELDS:
                blockers.append(f"No template exists for {kind}")
            if step["role"] == "ap":
                blockers.append(f"{kind} is AP-origin and is observation-only for this station-side plan")
            if any(field["status"] == "unknown_required" for field in step["fields"].values()):
                blockers.append(f"{kind} has unknown required fields")
            if any(field["status"] == "fuzz_variable" for field in step["fields"].values()):
                blockers.append(f"{kind} needs a valid baseline before varying fuzz fields")
            if step["timing"]["status"] == "unresolved":
                blockers.append(f"{kind} has unresolved timing")
        seed["validation"] = {"status": "blocked" if blockers else "review_required",
                              "blockers": list(dict.fromkeys(blockers))}
        seed["ready_for_transmission"] = False
    harness["template_format"] = 1
    harness["validation"] = {"status": "planning_only", "transmission_enabled": False,
                             "seed_count": len(harness["seeds"])}
    return harness
