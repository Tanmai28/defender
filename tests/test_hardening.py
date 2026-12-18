"""Tests for small hardening found by the code scans (SECURITY_REVIEW.md): programs of Windows are started by their full path, and the phone
server's token never travels unencrypted."""

import unittest
from pathlib import Path
from unittest import mock

from soc_app import assets
from soc_factory import notify


class WindowsPrograms(unittest.TestCase):
    def test_the_sweep_starts_netstat_and_arp_from_system32_only(self):
        started = []
        reply = mock.Mock(stdout="")
        with mock.patch.object(assets.os, "name", "nt"), mock.patch.object(assets.subprocess, "run", side_effect=lambda command, **k: started.append(command) or reply):
            assets.listeners()
            assets.neighbours()
            assets.connections({})
        self.assertEqual([Path(c[0]).name for c in started], ["netstat.exe", "arp.exe", "netstat.exe"])
        self.assertTrue(all(Path(c[0]).parent == assets.SYSTEM32 and Path(c[0]).is_absolute() for c in started))


class PhoneToken(unittest.TestCase):
    def sent(self, server: str) -> list:
        out = []
        with mock.patch.dict(notify.os.environ, {"NTFY_TOKEN": "not-a-real-token"}), \
             mock.patch.object(notify.urllib.request, "urlopen", side_effect=lambda r, **k: out.append(r) or mock.MagicMock()):
            notify.Ntfy("topic", server).send("title", "text")
        return out

    def test_the_token_goes_only_over_https_or_to_this_computer(self):
        for server in ("https://ntfy.example.com", "http://127.0.0.1:8080", "http://localhost:8080"):
            (request,) = self.sent(server)
            self.assertEqual(request.get_header("Authorization"), "Bearer not-a-real-token")
        with self.assertRaises(ValueError):
            self.sent("http://ntfy.example.com")


if __name__ == "__main__":
    unittest.main()
