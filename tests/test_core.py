"""Unit tests for ArmanPro VPN."""
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ["ARMANPRO_DATA_DIR"] = tempfile.mkdtemp(prefix="armanpro_test_")

from config_builder import (  # noqa: E402
    PROXY_PORT,
    TUN_MTU,
    WG_MTU,
    build_v2ray_config,
    build_wireguard_config,
)
from leak_check import LeakReport  # noqa: E402
from paths import BG_IMAGE_PATH  # noqa: E402
from ui_theme import get_palette  # noqa: E402


class TestArmanProCore(unittest.TestCase):
    def test_wireguard_zero_leak_config(self) -> None:
        cfg = build_wireguard_config(
            private_key="priv",
            local_ipv4="10.0.0.2",
            peer_public_key="pub",
            endpoint_host="127.0.0.1",
            endpoint_port=41820,
            log_path="engine.log",
            app_process_names=["ArmanProVPN.exe"],
            mode="tun",
            bypass_iran=True,
        )
        # Check AAAA block
        self.assertEqual(cfg["dns"]["rules"][0]["query_type"], ["AAAA"])
        self.assertEqual(cfg["dns"]["rules"][0]["rcode"], "NOERROR")
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")
        # Check DoH through proxy
        self.assertEqual(cfg["dns"]["servers"][0]["type"], "https")
        self.assertEqual(cfg["dns"]["servers"][0]["detour"], "proxy")
        # Check TUN MTU, mixed kernel-TCP stack, and strict_route
        tun = cfg["inbounds"][0]
        self.assertEqual(tun["type"], "tun")
        self.assertEqual(tun["mtu"], TUN_MTU)
        self.assertEqual(tun["stack"], "mixed")
        self.assertTrue(tun["strict_route"])
        # Check WG endpoint MTU
        ep = cfg["endpoints"][0]
        self.assertEqual(ep["mtu"], WG_MTU)
        # Check Clash API enabled for live speedometer
        self.assertIn("clash_api", cfg["experimental"])

    def test_v2ray_proxy_config(self) -> None:
        cfg = build_v2ray_config(
            {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "abc"},
            log_path="engine.log",
            app_process_names=[],
            mode="proxy",
        )
        self.assertEqual(cfg["inbounds"][0]["listen_port"], PROXY_PORT)
        self.assertEqual(cfg["outbounds"][0]["tag"], "proxy")

    def test_leak_report_badge(self) -> None:
        good = LeakReport("45.149.174.11", "US", "Windscribe", False, True, 12.5)
        self.assertTrue(good.zero_leaks)
        bad_v6 = LeakReport("45.149.174.11", "US", "Windscribe", True, True, 12.5)
        self.assertFalse(bad_v6.zero_leaks)
        bad_dns = LeakReport("45.149.174.11", "IR", "ISP", False, False, 1.0)
        self.assertFalse(bad_dns.zero_leaks)

    def test_theme_palettes(self) -> None:
        d = get_palette(True)
        l = get_palette(False)
        self.assertNotEqual(d.bg_primary, l.bg_primary)

    def test_background_asset_exists(self) -> None:
        self.assertTrue(BG_IMAGE_PATH.is_file(), f"Missing background image: {BG_IMAGE_PATH}")

    def test_logsetup_and_single_instance_imports(self) -> None:
        from logsetup import setup_logging
        from single_instance import ensure_single_instance

        self.assertTrue(callable(setup_logging))
        self.assertTrue(callable(ensure_single_instance))

    def test_ui_builds_with_flet(self) -> None:
        import threading
        from unittest.mock import MagicMock, patch
        import main
        import ui

        self.assertTrue(callable(main.main))
        page = MagicMock()
        page.window = MagicMock()
        with patch.object(threading, "Thread", return_value=MagicMock()):
            ui.main_ui(page)
        self.assertTrue(page.add.called)


if __name__ == "__main__":
    unittest.main()
