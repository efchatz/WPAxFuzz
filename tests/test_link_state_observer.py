import unittest

from link_state_observer import estimate


AP = "aa:bb:cc:dd:ee:01"
STA = "aa:bb:cc:dd:ee:02"


class LinkStateObserverTests(unittest.TestCase):
    def test_existing_link_does_not_claim_security_completion(self):
        result = estimate([{"time": 1.0, "kind": "data", "source": STA}], AP, STA)
        self.assertEqual(result["state"], "associated_security_unresolved")
        self.assertEqual(result["confidence"], "low")

    def test_successful_authentication_and_association_are_evidence(self):
        result = estimate([
            {"time": 1.0, "kind": "authentication_response", "source": AP, "status": 0},
            {"time": 2.0, "kind": "association_response", "source": AP, "status": 0},
        ], AP, STA)
        self.assertEqual(result["state"], "associated_security_unresolved")
        self.assertEqual(result["confidence"], "medium")
        self.assertEqual(len(result["evidence"]), 2)

    def test_failed_response_and_deauthentication_do_not_claim_transition(self):
        result = estimate([
            {"time": 1.0, "kind": "association_response", "source": AP, "status": 1},
            {"time": 2.0, "kind": "deauthentication", "source": AP},
        ], AP, STA)
        self.assertEqual(result["state"], "unknown")
        self.assertTrue(all("observed" in item["interpretation"] for item in result["evidence"]))

    def test_no_pair_evidence_is_unknown(self):
        result = estimate([], AP, STA)
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["confidence"], "none")


if __name__ == "__main__":
    unittest.main()
