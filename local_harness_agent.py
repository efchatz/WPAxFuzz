"""Optional local-model proposal for an offline, state-conditioned harness."""

import json
import os
from hashlib import sha256
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen


MODEL = "qwen3:1.7b"
ENDPOINT = "http://127.0.0.1:11434/api/chat"
MAX_STEPS = 4
KNOWLEDGE_PATH = Path(__file__).with_name("agent_knowledge") / "ieee80211_2024_core.json"


def load_knowledge():
    raw = KNOWLEDGE_PATH.read_bytes()
    pack = json.loads(raw)
    if pack.get("format") != 1 or not pack.get("rules"):
        raise ValueError("invalid local 802.11 knowledge pack")
    return pack, sha256(raw).hexdigest()


def _action_key(step):
    return f"{step['frame']}:{step['sender']}"


def _expected_for(step, seed):
    for index, original in enumerate(seed["steps"]):
        if _action_key(original) == _action_key(step):
            return dict(seed["expected_observations"][index])
    raise ValueError("step is not in the approved action catalog")


def apply_proposal(harness, proposal):
    """Apply only actions already approved by the state-aware rule catalog."""
    if not isinstance(proposal, dict):
        raise ValueError("agent proposal must be an object")
    if set(proposal) != {"seed_id", "sequence"}:
        raise ValueError("agent proposal has missing or unexpected fields")
    seed = next((item for item in harness["seeds"] if item["id"] == proposal.get("seed_id")), None)
    if seed is None or not seed["steps"]:
        raise ValueError("agent selected a seed with no approved actions")
    requested = proposal.get("sequence")
    if not isinstance(requested, list) or not 1 <= len(requested) <= MAX_STEPS:
        raise ValueError("agent sequence length is outside 1–4 steps")
    catalog = {_action_key(step): step for step in seed["steps"]}
    if any(not isinstance(key, str) or key not in catalog for key in requested):
        raise ValueError("agent proposed an action outside the state-aware catalog")
    steps = [dict(catalog[key]) for key in requested]
    expected = []
    for index, step in enumerate(steps):
        item = _expected_for(step, seed)
        item["after_step"] = index
        expected.append(item)
        step["timing"] = {"order": "start" if index == 0 else "after_expected_observation",
                          "delay_ms": None, "status": "unresolved"}
        if index:
            step["timing"]["after_observation"] = expected[index - 1]["frame"]
    seed["steps"] = steps
    seed["expected_observations"] = expected
    seed["lineage"] = {"generation": 0, "parent": None,
                       "mutation": "local_model_initial_order"}
    return seed["id"]


def propose_with_ollama(report, harness, *, feedback=None, endpoint=ENDPOINT, model=MODEL):
    """Send compact evidence to a loopback model; never send raw packets."""
    choices = {seed["id"]: sorted({_action_key(step) for step in seed["steps"]})
               for seed in harness["seeds"]
               if seed["steps"] and all(step["sender"] == "fuzzer" for step in seed["steps"])}
    if not choices:
        return None
    knowledge, _ = load_knowledge()
    schema = {
        "type": "object", "additionalProperties": False,
        "required": ["seed_id", "sequence"],
        "properties": {
            "seed_id": {"type": "string", "enum": list(choices)},
            "sequence": {"type": "array", "minItems": 1, "maxItems": MAX_STEPS,
                         "items": {"type": "string", "enum": sorted({a for values in choices.values() for a in values})}},
        },
    }
    summary = {
        "state": harness["observed_state"], "target_channel": harness["target"]["channel"],
        "pair_event_counts": report["target_profile"].get("pair_event_counts", {}),
        "ap_ie_ids": sorted({ie for adv in report["target_profile"].get("ap_advertisements", [])
                              for ie in adv.get("ie_ids", []) if isinstance(ie, int)}),
        "allowed_actions_by_seed": choices,
        "standard_rulebook": {"name": knowledge["name"],
                              "source_pdf_sha256": knowledge["source"]["local_pdf_sha256"],
                              "scope": knowledge["scope"],
                              "rules": [{"id": rule["id"], "clause": rule["clause"],
                                         "text": rule["text"]} for rule in knowledge["rules"]]},
    }
    if feedback is not None:
        summary["previous_trial_feedback"] = feedback
    request_body = {
        "model": model, "stream": False, "format": schema, "think": False,
        "options": {"temperature": 0.2, "num_ctx": 4096, "num_predict": 160},
        "messages": [
            {"role": "system", "content": (
                "You propose a review-only 802.11 sequence. Use only one seed's listed actions, "
                "in any order with repetition. The target's observed state is uncertain. "
                "Use the supplied standard-derived rulebook as constraints. Do not invent a state transition. "
                "A legitimate baseline is not yet established. Do not claim a disconnect is proven. "
                "If feedback is present, propose a next sequence for a separate future trial. "
                "Return only the requested JSON fields.")},
            {"role": "user", "content": json.dumps(summary, sort_keys=True)},
        ],
    }
    request = Request(endpoint, data=json.dumps(request_body).encode("utf-8"),
                      headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(request, timeout=90) as response:
        body = json.load(response)
    proposal = json.loads(body["message"]["content"])
    if proposal.get("seed_id") not in choices:
        raise ValueError("agent selected an unavailable seed")
    if any(action not in choices[proposal["seed_id"]] for action in proposal.get("sequence", [])):
        raise ValueError("agent mixed actions from different state/role catalogs")
    return proposal


def run_local_agent(report, harness):
    """Annotate the plan and use the deterministic result on model failure."""
    model = os.environ.get("WPAXFUZZ_AGENT_MODEL", MODEL)
    try:
        proposal = propose_with_ollama(report, harness, model=model)
        if proposal is None:
            harness["agent"] = {"backend": "local_ollama", "model": model,
                                "status": "no_eligible_seed"}
        else:
            selected = apply_proposal(harness, proposal)
            harness["agent"] = {"backend": "local_ollama", "model": model,
                                "status": "accepted", "selected_seed": selected}
    except (OSError, URLError, TimeoutError, ValueError, KeyError, TypeError) as error:
        harness["agent"] = {"backend": "local_ollama", "model": model,
                            "status": "fallback", "reason": str(error)[:200]}
    try:
        knowledge, knowledge_hash = load_knowledge()
        harness["agent"]["knowledge"] = {"name": knowledge["name"],
                                           "sha256": knowledge_hash,
                                           "source_pdf_sha256": knowledge["source"]["local_pdf_sha256"]}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return harness
