import unittest

from sequence_harness import build_initial_harness


class SequenceHarnessTests(unittest.TestCase):
    def test_observed_data_and_advertisement_produce_reviewable_seeds(self):
        report = {
            "format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
            "channel": "36", "state": "associated_security_unresolved", "confidence": "low",
            "evidence": [{"kind": "data", "frame_sha256": "data-hash"}],
            "target_profile": {
                "pair_event_counts": {"data": 363},
                "ap_advertisements": [{"kind": "beacon", "ie_ids": [0, 48],
                                        "rsn": {"pmf_capable": False, "pmf_required": False},
                                        "evidence": {"frame_sha256": "beacon-hash"}}],
                "sta_association_requests": [],
            },
        }
        harness = build_initial_harness(report)
        self.assertEqual(harness["target"]["channel"], "36")
        self.assertEqual(harness["observed_state"]["candidates"], ["S3", "S4"])
        self.assertEqual([seed["id"] for seed in harness["seeds"]],
                         ["active_link_cross_family", "active_link_target_side"])
        steps = harness["seeds"][0]["steps"]
        self.assertEqual([step["frame"] for step in steps],
                         ["probe_request", "rts", "probe_request"])
        self.assertFalse(steps[1]["observed"])
        self.assertEqual([item["frame"] for item in harness["seeds"][0]["context"]],
                         ["data", "ap_advertisement"])
        self.assertEqual([item["frame"] for item in harness["seeds"][0]["expected_observations"]],
                         ["probe_response", "cts", "probe_response"])
        self.assertEqual(steps[1]["timing"]["after_observation"], "probe_response")
        self.assertTrue(all(not seed["ready_for_transmission"] for seed in harness["seeds"]))
        self.assertEqual(harness["validation"]["status"], "planning_only")
        self.assertEqual(harness["template_format"], 2)
        self.assertEqual(steps[0]["fields"]["ssid"]["value"], "wildcard")
        self.assertEqual(steps[1]["fields"]["duration"]["status"], "fuzz_variable")
        self.assertEqual(steps[1]["fields"]["receiver_address"]["value"], report["ap"])
        self.assertEqual(harness["seeds"][1]["validation"]["status"], "blocked")
        self.assertTrue(any("control of that STA" in text for text in harness["seeds"][1]["validation"]["blockers"]))
        self.assertFalse(any(step["frame"] == "authentication_request" for seed in harness["seeds"]
                             for step in seed["steps"]))
        self.assertEqual(harness["seeds"][0]["disconnect_expectation"], "unexpected")
        self.assertEqual(harness["seeds"][0]["lineage"]["generation"], 0)

    def test_sta_request_ie_evidence_does_not_fill_unknown_field_values(self):
        report = {
            "format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
            "channel": "36", "state": "authenticated", "confidence": "medium", "evidence": [],
            "target_profile": {"pair_event_counts": {},
                               "ap_advertisements": [{"kind": "beacon", "ie_ids": [0, 48],
                                                       "evidence": {"frame_sha256": "a"}}],
                               "sta_association_requests": [{"kind": "association_request",
                                                              "ie_ids": [0, 1, 48],
                                                              "evidence": {"frame_sha256": "b"}}]},
        }
        harness = build_initial_harness(report)
        association = harness["seeds"][0]["steps"][0]
        self.assertEqual(association["fields"]["observed_sta_ie_ids"]["value"], [0, 1, 48])
        self.assertIsNone(association["fields"]["security_ies"]["value"])
        self.assertEqual(harness["seeds"][0]["disconnect_expectation"], "not_a_dos_candidate")

    def test_unknown_state_does_not_invent_disconnect_sequence(self):
        report = {"format": 1, "ap": "aa:bb:cc:dd:ee:01", "sta": "aa:bb:cc:dd:ee:02",
                  "state": "unknown", "confidence": "none", "evidence": [],
                  "target_profile": {"pair_event_counts": {}, "ap_advertisements": [],
                                     "sta_association_requests": []}}
        harness = build_initial_harness(report)
        self.assertEqual(harness["seeds"][0]["id"], "state_evidence_needed")
        self.assertEqual(harness["seeds"][0]["steps"], [])

    def test_missing_profile_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "target_profile"):
            build_initial_harness({"format": 1, "ap": "aa:bb:cc:dd:ee:01",
                                   "sta": "aa:bb:cc:dd:ee:02"})


if __name__ == "__main__":
    unittest.main()
