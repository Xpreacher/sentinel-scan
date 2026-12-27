import unittest
from unittest.mock import patch

from sentinel_scan.fingerprints import identify_service
from sentinel_scan.scanner import parse_ports, resolve_targets


class PortParsingTests(unittest.TestCase):
    def test_parses_and_deduplicates_ports(self):
        self.assertEqual(parse_ports("22,80,80,8000-8002"), (22, 80, 8000, 8001, 8002))

    def test_rejects_invalid_ranges(self):
        for spec in ("0", "65536", "80-22", "1,,2", "abc"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_ports(spec)

    def test_rejects_large_port_sets(self):
        with self.assertRaises(ValueError):
            parse_ports("1-1025")


class TargetResolutionTests(unittest.TestCase):
    def test_bounds_cidr_size(self):
        self.assertEqual(len(resolve_targets("192.0.2.0/24")), 254)
        with self.assertRaises(ValueError):
            resolve_targets("10.0.0.0/16")

    @patch("sentinel_scan.scanner.socket.getaddrinfo")
    def test_resolves_hostnames(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("192.0.2.1", 0)),
            (2, 1, 6, "", ("192.0.2.2", 0)),
        ]
        self.assertEqual(resolve_targets("example.test"), ("192.0.2.1", "192.0.2.2"))


class FingerprintTests(unittest.TestCase):
    def test_identifies_known_banner_and_cpe(self):
        fingerprint = identify_service(22, "SSH-2.0-OpenSSH_9.2p1 Debian-2")
        self.assertEqual(fingerprint.product, "openssh")
        self.assertEqual(fingerprint.version, "9.2p1")
        self.assertEqual(
            fingerprint.cpe_name,
            "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*",
        )

    def test_does_not_invent_a_product_version(self):
        fingerprint = identify_service(443, "")
        self.assertIsNone(fingerprint.cpe_name)
        self.assertIsNone(fingerprint.version)


if __name__ == "__main__":
    unittest.main()

    def test_guesses_os_and_expanded_services(self) -> None:
        from sentinel_scan.fingerprints import identify_service
        ssh_fp = identify_service(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")
        self.assertEqual(ssh_fp.product, "openssh")
        self.assertEqual(ssh_fp.os_guess, "Ubuntu Linux")
        iis_fp = identify_service(80, "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0")
        self.assertEqual(iis_fp.product, "internet_information_services")
        self.assertEqual(iis_fp.os_guess, "Windows")

    def test_allows_full_port_range_when_explicitly_enabled(self) -> None:
        from sentinel_scan.scanner import parse_ports
        ports = parse_ports("1-2000", max_ports=65535)
        self.assertEqual(len(ports), 2000)

