import io
import json
import unittest
from unittest.mock import patch

from local_harness_agent import load_knowledge, propose_with_ollama
from sequence_harness import build_initial_harness


def active_report():
    return {
        "format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
        "channel": "36", "state": "associated_security_unresolved", "confidence": "low",
        "evidence": [{"kind": "data", "source": "aa:bb:cc:dd:ee:02",
                      "receiver": "aa:bb:cc:dd:ee:01", "frame_sha256": "sample"}],
        "target_profile": {"pair_event_counts": {"data": 5},
                           "ap_advertisements": [{"kind": "beacon", "ie_ids": [0, 48],
                                                   "evidence": {"frame_sha256": "ap-sample"}}],
                           "sta_association_requests": []},
    }


class LocalAgentTests(unittest.TestCase):
    def test_standard_rulebook_is_sent_as_compact_grounding(self):
        report = active_report()
        harness = build_initial_harness(report)
        response = {"message": {"content": json.dumps({
            "seed_id": "active_link_cross_family",
            "sequence": ["probe_request:fuzzer", "rts:fuzzer"],
            "hypothesis": "Check for unexpected loss",
        })}}
        with patch("local_harness_agent.urlopen", return_value=io.BytesIO(
            json.dumps(response).encode("utf-8"),
        )) as call:
            proposal = propose_with_ollama(report, harness)
        body = json.loads(call.call_args.args[0].data)
        pack, digest = load_knowledge()
        self.assertEqual(len(digest), 64)
        self.assertEqual(len(pack["source"]["local_pdf_sha256"]), 64)
        self.assertEqual(body["messages"][1]["content"].count("PMF_GATE"), 1)
        self.assertNotIn(report["ap"], body["messages"][1]["content"])
        self.assertEqual(proposal["seed_id"], "active_link_cross_family")

    def test_valid_local_proposal_reorders_only_approved_actions(self):
        proposal = {"seed_id": "active_link_cross_family",
                    "sequence": ["rts:fuzzer", "probe_request:fuzzer", "rts:fuzzer"],
                    "hypothesis": "Check for unexpected loss after a mixed control/management sequence"}
        with patch("local_harness_agent.propose_with_ollama", return_value=proposal):
            harness = build_initial_harness(active_report(), use_local_agent=True)
        self.assertEqual(harness["agent"]["status"], "accepted")
        seed = harness["seeds"][0]
        self.assertEqual([step["frame"] for step in seed["steps"]],
                         ["rts", "probe_request", "rts"])
        self.assertEqual([item["after_step"] for item in seed["expected_observations"]], [0, 1, 2])
        self.assertEqual(seed["lineage"]["mutation"], "local_model_initial_order")
        self.assertIn("should remain connected", seed["hypothesis"])
        self.assertIn("mixed control/management", seed["agent_rationale"])
        self.assertFalse(seed["ready_for_transmission"])

    def test_invalid_proposal_falls_back_to_rule_catalog(self):
        proposal = {"seed_id": "active_link_cross_family", "sequence": ["deauthentication:ap"],
                    "hypothesis": "invalid"}
        with patch("local_harness_agent.propose_with_ollama", return_value=proposal):
            harness = build_initial_harness(active_report(), use_local_agent=True)
        self.assertEqual(harness["agent"]["status"], "fallback")
        self.assertEqual([step["frame"] for step in harness["seeds"][0]["steps"]],
                         ["probe_request", "rts", "probe_request"])

    def test_unavailable_model_falls_back(self):
        with patch("local_harness_agent.propose_with_ollama", side_effect=OSError("offline")):
            harness = build_initial_harness(active_report(), use_local_agent=True)
        self.assertEqual(harness["agent"]["status"], "fallback")

    def test_agent_cannot_mix_target_side_action_into_fuzzer_seed(self):
        proposal = {"seed_id": "active_link_cross_family",
                    "sequence": ["qos_null_data:aa:bb:cc:dd:ee:02"],
                    "hypothesis": "mixed roles"}
        with patch("local_harness_agent.propose_with_ollama", return_value=proposal):
            harness = build_initial_harness(active_report(), use_local_agent=True)
        self.assertEqual(harness["agent"]["status"], "fallback")


if __name__ == "__main__":
    unittest.main()
