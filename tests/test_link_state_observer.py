import importlib.util
from pathlib import Path
import tempfile
import unittest

from link_state_observer import estimate, observations_from_pcap, rsn_capabilities, target_profile_from_pcap


AP = "aa:bb:cc:dd:ee:01"
STA = "aa:bb:cc:dd:ee:02"


class LinkStateObserverTests(unittest.TestCase):
    def test_rsn_pmf_bits_are_parsed_only_when_complete(self):
        rsn = bytes.fromhex("0100000fac040100000fac040100000fac02c000")
        self.assertEqual(rsn_capabilities(rsn),
                         {"status": "parsed", "pmf_capable": True, "pmf_required": True})
        self.assertEqual(rsn_capabilities(rsn[:-1])["status"], "truncated")
        self.assertIsNone(rsn_capabilities(rsn[:-1])["pmf_capable"])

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

    @unittest.skipUnless(importlib.util.find_spec("scapy"), "Scapy not installed")
    def test_profile_separates_ap_advertisement_and_sta_request(self):
        from scapy.all import Dot11, Dot11AssoReq, Dot11Beacon, Dot11Elt, RadioTap, wrpcap

        rsn = bytes.fromhex("0100000fac040100000fac040100000fac02c000")
        beacon = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                                    addr2=AP, addr3=AP) / Dot11Beacon() /
                  Dot11Elt(ID=0, info=b"TestNet") / Dot11Elt(ID=48, info=rsn))
        request = (RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) /
                   Dot11AssoReq() / Dot11Elt(ID=48, info=rsn))
        other = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                                   addr2="aa:bb:cc:dd:ee:03", addr3="aa:bb:cc:dd:ee:03") /
                 Dot11Beacon() / Dot11Elt(ID=48, info=rsn))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            wrpcap(str(path), [beacon, request, other])
            profile = target_profile_from_pcap(path, AP, STA)
        self.assertEqual(profile["counts"]["ap_beacons"], 1)
        self.assertEqual(profile["counts"]["sta_association_requests"], 1)
        self.assertEqual(len(profile["ap_advertisements"]), 1)
        self.assertEqual(len(profile["sta_association_requests"]), 1)
        self.assertTrue(profile["ap_advertisements"][0]["rsn"]["pmf_required"])
        self.assertEqual(profile["negotiated_pmf"], "unknown")
        self.assertEqual(profile["pair_event_counts"]["association_request"], 1)
        self.assertEqual(profile["pair_evidence"][0]["receiver"], AP)

    @unittest.skipUnless(importlib.util.find_spec("scapy"), "Scapy not installed")
    def test_eapol_is_observed_without_claiming_handshake_completion(self):
        from scapy.all import Dot11, EAPOL, LLC, RadioTap, SNAP, wrpcap

        frame = (RadioTap() / Dot11(type=2, subtype=0, FCfield=2,
                                  addr1=STA, addr2=AP, addr3=AP) /
                 LLC() / SNAP(code=0x888e) / EAPOL(version=2, type=3))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            wrpcap(str(path), [frame])
            observations = list(observations_from_pcap(path, AP, STA))
            profile = target_profile_from_pcap(path, AP, STA)
        self.assertEqual(observations[0]["kind"], "eapol")
        self.assertEqual(profile["pair_event_counts"]["eapol"], 1)
        self.assertEqual(profile["negotiated_pmf"], "unknown")


if __name__ == "__main__":
    unittest.main()
