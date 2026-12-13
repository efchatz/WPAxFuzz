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
        self.assertEqual([seed["id"] for seed in harness["seeds"]],
                         ["observed_link_continuity", "discovery_to_association"])
        steps = harness["seeds"][1]["steps"]
        self.assertTrue(steps[0]["observed"])
        self.assertFalse(steps[3]["observed"])
        self.assertTrue(all(not seed["ready_for_transmission"] for seed in harness["seeds"]))

    def test_missing_profile_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "target_profile"):
            build_initial_harness({"format": 1, "ap": "aa:bb:cc:dd:ee:01",
                                   "sta": "aa:bb:cc:dd:ee:02"})


if __name__ == "__main__":
    unittest.main()
