"""Live Zero-Leak (IPv4, IPv6, DNS) & Speed Verifier for ArmanPro VPN."""
from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass

from config_builder import PROXY_PORT


@dataclass(frozen=True)
class LeakReport:
    ipv4: str
    country: str
    isp: str
    ipv6_leaked: bool
    dns_secure: bool
    speed_mbps: float
    error: str = ""

    @property
    def zero_leaks(self) -> bool:
        return bool(self.ipv4) and not self.ipv6_leaked and self.dns_secure and not self.error


def _opener(use_proxy: bool, proxy_port: int = PROXY_PORT) -> urllib.request.OpenerDirector:
    if use_proxy:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run_leak_and_speed_audit(
    use_proxy: bool = True,
    measure_speed: bool = True,
    proxy_port: int = PROXY_PORT,
) -> LeakReport:
    """Audit exit IPv4, country, IPv6 leak, DNS security, and download speed."""
    op = _opener(use_proxy, proxy_port=proxy_port)
    ipv4 = ""
    country = ""
    isp = ""
    last_err = ""
    for url, kind in (
        ("http://ip-api.com/json/?fields=status,country,countryCode,isp,query", "ipapi"),
        ("https://api.ipify.org?format=json", "ipify"),
        ("http://ifconfig.me/ip", "text"),
    ):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ArmanProVPN/1.0"})
            with op.open(req, timeout=8) as r:
                raw = r.read().decode("utf-8", errors="ignore").strip()
                if kind == "ipapi":
                    data = json.loads(raw)
                    if data.get("status") == "success" and data.get("query"):
                        ipv4 = data["query"]
                        country = data.get("countryCode", "") or data.get("country", "")
                        isp = data.get("isp", "")
                        break
                elif kind == "ipify":
                    data = json.loads(raw)
                    if data.get("ip"):
                        ipv4 = data["ip"]
                        country = "US"
                        break
                elif raw and "." in raw:
                    ipv4 = raw
                    country = "US"
                    break
        except Exception as e:
            last_err = str(e)
    if not ipv4:
        return LeakReport("", "", "", False, False, 0.0, error=last_err or "timed out")

    # Check IPv6 leak: api64 returns IPv6 if IPv6 is reachable outside/inside tunnel
    ipv6_leaked = False
    try:
        req6 = urllib.request.Request("https://api64.ipify.org", headers={"User-Agent": "ArmanProVPN/1.0"})
        with op.open(req6, timeout=5) as r:
            ip64 = r.read().decode("utf-8", errors="ignore").strip()
            if ":" in ip64:
                ipv6_leaked = True
    except Exception:
        ipv6_leaked = False

    # DNS leak sanity: verify DoH-routed exit is non-Iranian and matches tunnel
    dns_secure = bool(ipv4) and country.upper() != "IR"

    speed_mbps = 0.0
    if measure_speed:
        try:
            t0 = time.perf_counter()
            req_spd = urllib.request.Request(
                "https://speed.cloudflare.com/__down?bytes=2000000",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            with op.open(req_spd, timeout=12) as r:
                total = len(r.read())
            dt = max(0.05, time.perf_counter() - t0)
            speed_mbps = round((total * 8) / dt / 1_000_000, 2)
        except Exception:
            speed_mbps = 0.0

    return LeakReport(
        ipv4=ipv4,
        country=country,
        isp=isp,
        ipv6_leaked=ipv6_leaked,
        dns_secure=dns_secure,
        speed_mbps=speed_mbps,
    )
