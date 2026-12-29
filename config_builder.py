"""Zero-leak sing-box config builder (1.14+ format) for ArmanPro VPN.
Enforces strict DNS/IPv6/WebRTC leak protection, ADSL-tuned MTU, and live Clash API traffic stats.
"""
from __future__ import annotations

from dataclasses import dataclass

from paths import CACHE_DB, CLASH_API_ADDR

TUN_NAME = "ArmanProTUN"
TUN_V4 = "172.19.0.1"
TUN_V6 = "fdfe:dcba:9876::1"
TUN_MTU = 1400  # ADSL/PPPoE fragmentation-safe MTU
WG_MTU = 1380   # WireGuard overhead-safe MTU
FAKE_IP_RANGE = "198.18.0.0/15"
PROXY_PORT = 10808
PROBE_PORT = 20808
PROXY_TAG = "proxy"
ALWAYS_REAL_DNS = ("msftncsi.com", "msftconnecttest.com")


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    address: str


def parent_domain(host: str) -> str:
    labels = host.strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else host.strip(".")


def _assemble_config(
    outbounds: list,
    log_path: str,
    app_process_names: list,
    mode: str = "proxy",
    bypass_iran: bool = True,
    real_dns: list | None = None,
    reject_udp_in_tun: bool = True,
    endpoints: list | None = None,
) -> dict:
    if mode not in ("proxy", "tun"):
        raise ValueError(f"Unsupported mode: {mode}")

    # Zero-leak DNS rules:
    # 1. Block AAAA (IPv6) queries cleanly so IPv6 never leaks
    # 2. Route real DNS domains through encrypted DoH inside the tunnel
    # 3. Only .ir domains use local DNS if bypass_iran is enabled
    # 4. In TUN mode, use FakeIP for instant zero-leak resolution
    dns_rules = [
        {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},
        {"domain_suffix": real_dns or list(ALWAYS_REAL_DNS), "action": "route", "server": "dns-remote"},
    ]
    if bypass_iran:
        dns_rules.append({"domain_suffix": [".ir"], "action": "route", "server": "dns-local"})
    if mode == "tun":
        dns_rules.append({"query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60})

    rules = [{"action": "sniff"}]
    if mode == "tun":
        rules.extend([
            {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"},
        ])
    rules.append({"inbound": ["probe-in"], "action": "route", "outbound": PROXY_TAG})
    if app_process_names:
        rules.append({"process_name": list(app_process_names), "action": "route", "outbound": "direct"})
    rules.append({"ip_is_private": True, "action": "route", "outbound": "direct"})
    if bypass_iran:
        rules.append({"domain_suffix": [".ir"], "action": "route", "outbound": "direct"})
    if mode == "tun" and reject_udp_in_tun:
        # Prevents WebRTC / STUN UDP leaks outside or around the tunnel
        rules.append({"network": "udp", "action": "reject"})

    inbounds = [
        {"type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT},
    ]
    if mode == "tun":
        inbounds.insert(0, {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_NAME,
            "address": [f"{TUN_V4}/30", f"{TUN_V6}/126"],
            "mtu": TUN_MTU,
            "auto_route": True,
            "strict_route": True,
            "stack": "mixed",
        })
    else:
        inbounds.insert(0, {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": PROXY_PORT,
            "set_system_proxy": False,
        })

    dns_servers = [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},
        {"type": "https", "tag": "dns-fallback", "server": "8.8.8.8", "detour": PROXY_TAG},
        {"type": "local", "tag": "dns-local"},
    ]
    if mode == "tun":
        dns_servers.append({"type": "fakeip", "tag": "dns-fake", "inet4_range": FAKE_IP_RANGE})

    cfg = {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": PROXY_TAG,
            "auto_detect_interface": True,
            "find_process": True,
            "default_domain_resolver": "dns-remote",
        },
        "experimental": {
            "clash_api": {"external_controller": CLASH_API_ADDR},
            "cache_file": {"enabled": True, "path": str(CACHE_DB), "store_fakeip": mode == "tun"},
        },
    }
    if endpoints:
        cfg["endpoints"] = endpoints
    return cfg


def build_wireguard_config(
    private_key: str,
    local_ipv4: str,
    peer_public_key: str,
    endpoint_host: str,
    endpoint_port: int,
    log_path: str,
    app_process_names: list,
    mode: str = "proxy",
    bypass_iran: bool = True,
    preshared_key: str = "",
) -> dict:
    peer = {
        "address": endpoint_host,
        "port": endpoint_port,
        "public_key": peer_public_key,
        "allowed_ips": ["0.0.0.0/0"],
        "persistent_keepalive_interval": 25,
    }
    if preshared_key:
        peer["pre_shared_key"] = preshared_key
    endpoint = {
        "type": "wireguard",
        "tag": PROXY_TAG,
        "system": False,
        "mtu": WG_MTU,
        "address": [f"{local_ipv4}/32"],
        "private_key": private_key,
        "peers": [peer],
    }
    outbounds = [{"type": "direct", "tag": "direct"}]
    return _assemble_config(
        outbounds, log_path, app_process_names,
        mode=mode, bypass_iran=bypass_iran, reject_udp_in_tun=False, endpoints=[endpoint],
    )


def build_v2ray_config(
    node_outbound: dict,
    log_path: str,
    app_process_names: list,
    mode: str = "proxy",
    bypass_iran: bool = True,
    resolved: ResolvedHost | None = None,
) -> dict:
    ob = dict(node_outbound)
    ob["tag"] = PROXY_TAG
    if resolved and ob.get("server") == resolved.hostname:
        ob["server"] = resolved.address
    outbounds = [ob, {"type": "direct", "tag": "direct"}]
    real_dns = list(ALWAYS_REAL_DNS)
    if resolved:
        real_dns.append(parent_domain(resolved.hostname))
    return _assemble_config(
        outbounds, log_path, app_process_names,
        mode=mode, bypass_iran=bypass_iran, real_dns=real_dns, reject_udp_in_tun=True,
    )
