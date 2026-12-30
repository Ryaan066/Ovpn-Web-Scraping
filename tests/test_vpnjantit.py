import io
import os
import unittest
import zipfile
from unittest import mock

import fetch_servers
from onevpn_core import config as core_config
from onevpn_core import history as core_history
from onevpn_core import vpnjantit


SAMPLE_OVPN = (
    "client\n"
    "dev tun\n"
    "proto udp\n"
    "remote am2.vpnjantit.com 1194\n"
    "remote 194.36.37.59 1194\n"
    "cipher AES-128-CBC\n"
    "auth SHA1\n"
    "auth-user-pass\n"
    "verb 3\n"
    "<ca>\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIB\n"
    "-----END CERTIFICATE-----\n"
    "</ca>\n"
)

SAMPLE_CARD = (
    '<div class="col-lg-3 col-md-6">'
    '<h2 class="heading"><img src="/assets/bendera/armenia.svg" width="50px" alt="Armenia">'
    '<strong>FREE OpenVPN Armenia 2</strong></h2>'
    '<li>am2.vpnjantit.com</li><li>Active 7 Days</li>'
    '<a href=/download-openvpn.php?server=am2>Download Config</a>'
    '<a href="/create-free-account?server=am2&amp;type=OpenVPN">Create</a>'
    '</div>'
)

SAMPLE_CATALOG = (
    "<html><body>" + SAMPLE_CARD +
    '<div class="col-lg-3 col-md-6">'
    '<h2 class="heading"><img src="/assets/bendera/india.svg" width="50px" alt="India">'
    '<strong>FREE OpenVPN India 1</strong></h2>'
    '<li>Active 2 Days</li><a href="/download-openvpn.php?server=in1">Download</a>'
    '</div>'
    '<div class="col-lg-3 col-md-6">'
    '<h2 class="heading"><img src="/assets/bendera/singapore.svg" width="50px" alt="Singapore">'
    '<strong>FREE OpenVPN Singapore Premium</strong></h2>'
    '<li>Active 7 Days</li><a href="/download-openvpn.php?server=premisg1">Download</a>'
    '</div></body></html>'
)


def _sample_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("root/vpn/am2.vpnjantit.com/am2.vpnjantit-tcp-992.ovpn", SAMPLE_OVPN.replace("udp", "tcp"))
        archive.writestr("root/vpn/am2.vpnjantit.com/am2.vpnjantit-udp-1194.ovpn", SAMPLE_OVPN)
    return buffer.getvalue()


class _FakeResponse:
    def __init__(self, status_code=200, text="", content=None, url=None):
        self.status_code = status_code
        self.text = text
        self.content = content if content is not None else text.encode("utf-8")
        self.url = url or ""

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class VpnJantitCollectorTests(unittest.TestCase):
    def test_parse_catalog_page_extracts_free_servers(self):
        servers = vpnjantit._parse_catalog_page(SAMPLE_CATALOG)
        self.assertEqual([s["code"] for s in servers], ["am2", "in1"])
        self.assertEqual(servers[0]["hostname"], "am2.vpnjantit.com")
        self.assertEqual(servers[0]["country"], "Armenia")
        self.assertEqual(servers[0]["active_days"], 7)
        self.assertEqual(servers[1]["active_days"], 2)

    def test_fetch_vpnjantit_builds_candidates_with_shared_credentials(self):
        with mock.patch.object(
            vpnjantit, "list_vpnjantit_servers",
            return_value=[{"code": "am2", "hostname": "am2.vpnjantit.com", "country": "Armenia", "country_code": "XX", "active_days": 7}],
        ), mock.patch.object(vpnjantit, "_fetch_profiles", return_value=[("am2.vpnjantit-udp-1194.ovpn", SAMPLE_OVPN)]), \
             mock.patch.dict(os.environ, {"VPNJANTIT_USERNAME": "ryaanvpn03-vpnjantit.com", "VPNJANTIT_PASSWORD": "Ryaan2026"}, clear=False):
            result = vpnjantit.fetch_vpnjantit()

        self.assertEqual(len(result), 1)
        candidate = result[0]
        self.assertEqual(candidate["source"], "vpnjantit")
        self.assertEqual(candidate["country"], "Armenia")
        self.assertTrue(candidate["requires_auth"])
        self.assertEqual(candidate["username"], "ryaanvpn03-vpnjantit.com")
        self.assertEqual(candidate["password"], "Ryaan2026")
        self.assertIn("remote am2.vpnjantit.com 1194", candidate["ovpn_text"])

    def test_select_profile_prefers_udp_1194(self):
        selected = vpnjantit._select_profile([
            ("am2.vpnjantit-tcp-992.ovpn", SAMPLE_OVPN),
            ("am2.vpnjantit-udp-1194.ovpn", SAMPLE_OVPN),
        ])
        self.assertEqual(selected[0], "am2.vpnjantit-udp-1194.ovpn")

    def test_fetch_profiles_reads_ovpn_members_from_zip(self):
        with mock.patch.object(vpnjantit.requests, "get", return_value=_FakeResponse(200, content=_sample_zip(), url="https://www.vpnjantit.com/download-openvpn.php?server=am2")):
            profiles = vpnjantit._fetch_profiles("am2")
        self.assertEqual(len(profiles), 2)
        self.assertTrue(all(name.endswith(".ovpn") for name, _ in profiles))

    def test_missing_credentials_returns_empty(self):
        with mock.patch.dict(os.environ, {"VPNJANTIT_USERNAME": "", "VPNJANTIT_PASSWORD": ""}, clear=False):
            self.assertEqual(vpnjantit.fetch_vpnjantit(), [])

    def test_source_is_registered(self):
        self.assertIn("vpnjantit", core_config.APPROVED_SOURCES)
        self.assertEqual(core_history._infer_source_from_id("vpnjantit_194_36_37_59_1194_udp"), "vpnjantit")


if __name__ == "__main__":
    unittest.main()
