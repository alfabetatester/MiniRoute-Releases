import unittest
from unittest.mock import patch
from prepare_smartdns import build, smart_source, fetch, SHA
B = "||ads.example^\n||tracker.example^\n"
S = "\n".join(f"||{host}^$dnsrewrite=NOERROR;A;1.1.1.1" for host in ("chatgpt.com", "claude.ai", "gemini.google.com"))
D = "direct.example\n"
F = (1, 3, 1)

class TestPolicy(unittest.TestCase):
    def test_compact_deterministic_and_single_filter(self):
        p = build(B + "||ads.example^\n", S, D, "a"*40, F)
        self.assertEqual(p["sources"], {"oisd": p["blocks"]})
        self.assertEqual(p["provenance"]["blockCount"], 2)
        self.assertEqual(p["provenance"]["blockMaintainer"], "Stephan van Ruth")
        self.assertEqual(p["provenance"]["blockLicense"], "GNU GPL version 3")
        self.assertEqual(p["provenance"]["blockLicenseSource"], "https://github.com/sjhgvr/oisd/blob/main/LICENSE")
        self.assertEqual(p["provenance"]["smartDomains"], 3)
        self.assertEqual(p["direct"]["whitelist_domains"], D)

    def test_multiple_addresses_preserved_and_overlap_reported(self):
        p = build(B, S + "\n||chatgpt.com^$dnsrewrite=NOERROR;A;8.8.8.8\n||sub.ads.example^$dnsrewrite=NOERROR;A;8.8.8.8", D, "a"*40, F)
        self.assertEqual(p["provenance"]["rewriteCount"], 5)
        self.assertEqual(p["provenance"]["blockedSmartDomains"], ["sub.ads.example"])

    def test_rejects_bad_sources(self):
        for b,s,d in ((B+"||chatgpt.com^\n",S,D), ("<html>bad",S,D), (B,S.replace("1.1.1.1","127.0.0.1"),D), (B,S,"a..example"), ("",S,D)):
            with self.assertRaises(ValueError):
                build(b,s,d,"a"*40,F)

    def test_commit_hash_formats(self):
        self.assertIsNotNone(SHA.fullmatch('a'*40))
        self.assertIsNotNone(SHA.fullmatch('a'*64))
        self.assertIsNone(SHA.fullmatch('a'*41))

    def test_private_token_cannot_leak_to_other_origin(self):
        with self.assertRaises(ValueError):
            fetch("https://example.com", "not-a-real-token")

if __name__ == "__main__":
    unittest.main()
