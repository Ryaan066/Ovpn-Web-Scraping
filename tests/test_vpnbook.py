import unittest
from unittest import mock

import fetch_servers
from onevpn_core import config as core_config
from onevpn_core import history as core_history
from onevpn_core import vpnbook


SAMPLE_OVPN = (
    "client\n"
    "dev tun1\n"
    "proto tcp\n"
    "remote us16.vpnbook.com 443\n"
    "resolv-retry infinite\n"
    "nobind\n"
    "persist-key\n"
    "persist-tun\n"
    "auth-user-pass\n"
    "verb 3\n"
    "<ca>\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIB\n"
    "-----END CERTIFICATE-----\n"
    "</ca>\n"
)

SAMPLE_PAGE = (
    '<div class="text">Username: vpnbook. Password: spu4tmv. '
    'The same login works on every OpenVPN and PPTP server.</div>'
    '<script>self.__next_f.push([1,"{\\"servers\\":['
    '{\\"id\\":\\"us16\\",\\"name\\":\\"US Server 1\\",\\"hostname\\":\\"us16.vpnbook.com\\",'
    '\\"ipAddress\\":\\"147.135.15.16\\",\\"countryCode\\":\\"US\\",\\"countryName\\":\\"United States\\"},'
    '{\\"id\\":\\"de20\\",\\"name\\":\\"Germany Server 1\\",\\"hostname\\":\\"de20.vpnbook.com\\",'
    '\\"ipAddress\\":\\"51.75.145.20\\",\\"countryCode\\":\\"DE\\",\\"countryName\\":\\"Germany\\"}'
    ']} "])</script>'
)


class _FakeResponse:
    def __init__(self, status_code=200, text="", content=None, url=None):
        self.status_code = status_code
        self.text = text
        self.content = content if content is not None else text.encode("utf-8")
        self.url = url or ""

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class VpnBookCollectorTests(unittest.TestCase):
    def test_parse_credentials_and_servers(self):
        self.assertEqual(vpnbook._parse_credentials(SAMPLE_PAGE), ("vpnbook", "spu4tmv"))
        servers = vpnbook._parse_servers(SAMPLE_PAGE)
        self.assertEqual([s["id"] for s in servers], ["us16", "de20"])
        self.assertEqual(servers[0]["hostname"], "us16.vpnbook.com")
        self.assertEqual(servers[1]["country_code"], "DE")

    def test_fetch_vpnbook_builds_candidates_with_shared_credentials(self):
        def fake_get(url, **kwargs):
            if url == vpnbook.PAGE_URL:
                return _FakeResponse(200, SAMPLE_PAGE, url=vpnbook.PAGE_URL)
            if url == vpnbook.API_URL:
                hostname = kwargs.get("params", {}).get("hostname")
                protocol = kwargs.get("params", {}).get("protocol")
                profile = SAMPLE_OVPN.replace("tcp", "udp") if protocol.startswith("udp") else SAMPLE_OVPN
                profile = profile.replace("us16.vpnbook.com", hostname)
                return _FakeResponse(200, profile, url=vpnbook.API_URL)
            raise AssertionError(f"unexpected URL {url}")

        with mock.patch.object(vpnbook.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_vpnbook()

        self.assertEqual(len(result), 8)
        first = result[0]
        self.assertEqual(first["source"], "vpnbook")
        self.assertEqual(first["country"], "United States")
        self.assertEqual(first["country_code"], "US")
        self.assertTrue(first["requires_auth"])
        self.assertEqual(first["username"], "vpnbook")
        self.assertEqual(first["password"], "spu4tmv")
        self.assertIn("remote us16.vpnbook.com 443", first["ovpn_text"])

    def test_missing_credentials_returns_empty(self):
        with mock.patch.object(vpnbook.requests, "get", return_value=_FakeResponse(200, "<html></html>", url=vpnbook.PAGE_URL)):
            self.assertEqual(vpnbook.fetch_vpnbook(), [])

    def test_source_is_registered(self):
        self.assertIn("vpnbook", core_config.APPROVED_SOURCES)
        self.assertEqual(core_history._infer_source_from_id("vpnbook_147_135_15_16_443_tcp"), "vpnbook")


if __name__ == "__main__":
    unittest.main()
