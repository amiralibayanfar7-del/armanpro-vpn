"""ArmanPro VPN Desktop UI (Flet)."""
from __future__ import annotations

import json
import threading
import time
from typing import Any

import flet as ft

from config_builder import PROBE_PORT, PROXY_PORT, build_v2ray_config, build_wireguard_config
from engine import EngineManager, cleanup_orphan_engine, is_admin
import last_location
from leak_check import run_leak_and_speed_audit
from net_utils import probe_v2ray_nodes, race_targets, resolve_hosts
from paths import APP_DIR, APP_TITLE, BG_IMAGE_PATH, DOMAIN_CACHE, ENGINE_EXE, ICON_PATH, LOG_PATH, SETTINGS_PATH, WG_KEYS_PATH
from secrets_store import SecretStore, StoredSecrets
from ui_texts import (
    APP_HEADER,
    APP_SUBHEADER,
    BADGE_DNS,
    BADGE_IPV6,
    BADGE_MTU,
    BTN_CONNECT,
    BTN_CONNECTING,
    BTN_DISCONNECT,
    BTN_LEAK_TEST,
    BTN_RACE,
    STATUS_CONNECTED,
    STATUS_DISCONNECTED,
    TAB_SETTINGS,
    TAB_US_STATIC,
    TAB_V2RAY,
)
from ui_theme import get_palette
from v2ray_parser import parse_links
from windscribe_api import WindscribeApi, get_or_create_wg_keys

NODES_CACHE_PATH = APP_DIR / "us_nodes_cache.json"


def _load_settings() -> dict:
    if SETTINGS_PATH.exists():
        try:
            return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"mode": "proxy", "bypass_iran": True, "dark": True, "auto_connect": False}


def _save_settings(data: dict) -> None:
    try:
        SETTINGS_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def _fmt_speed(bps: int) -> str:
    if bps <= 0:
        return "0 KB/s"
    kbps = bps / 1024
    if kbps < 1024:
        return f"{kbps:.0f} KB/s"
    return f"{kbps / 1024:.2f} MB/s"


def main_ui(page: ft.Page) -> None:
    cleanup_orphan_engine()
    settings = _load_settings()
    pal = get_palette(settings.get("dark", True))

    page.title = APP_TITLE
    page.window.width = 480
    page.window.height = 760
    page.window.resizable = True
    page.rtl = True
    page.theme_mode = ft.ThemeMode.DARK if settings.get("dark", True) else ft.ThemeMode.LIGHT
    page.bgcolor = pal.bg_primary
    if ICON_PATH.exists():
        page.window.icon = str(ICON_PATH)

    engine = EngineManager()
    store = SecretStore()
    ws = WindscribeApi(domain_cache=DOMAIN_CACHE)
    state: dict[str, Any] = {
        "connected": False,
        "connecting": False,
        "sess": None,
        "us_nodes": [],
        "selected_node": None,
        "v2ray_nodes": [],
        "active_ip": "—",
        "connected_at": 0.0,
    }

    # --- UI Controls ---
    status_txt = ft.Text(STATUS_DISCONNECTED, size=15, weight=ft.FontWeight.BOLD, color=pal.text_secondary)
    ip_txt = ft.Text("IP ثابت فعلی: —", size=14, weight=ft.FontWeight.W_600, color=pal.accent)
    timer_txt = ft.Text("00:00:00", size=13, color=pal.text_secondary)
    speed_txt = ft.Text("↓ 0 KB/s   |   ↑ 0 KB/s", size=13, weight=ft.FontWeight.W_500, color=pal.text_primary)
    leak_result_txt = ft.Text("برای اطمینان از صفر بودن نشت IP/DNS دکمه تست را بزنید.", size=12, color=pal.text_secondary)

    connect_btn = ft.Button(
        content=BTN_CONNECT,
        icon=ft.Icons.BOLT,
        bgcolor=pal.accent,
        color="#04151A",
        height=50,
        width=360,
        style=ft.ButtonStyle(shape=ft.RoundedRectangleBorder(radius=14)),
    )
    race_btn = ft.OutlinedButton(content=BTN_RACE, icon=ft.Icons.SPEED, width=360)
    leak_btn = ft.OutlinedButton(content=BTN_LEAK_TEST, icon=ft.Icons.VERIFIED_USER, width=360)

    nodes_col = ft.Column(spacing=6, scroll=ft.ScrollMode.AUTO, height=210)
    v2_input = ft.TextField(label="لینک‌های V2Ray (vless/vmess/trojan/hy2)", multiline=True, min_lines=3, max_lines=4)
    v2_col = ft.Column(spacing=6, scroll=ft.ScrollMode.AUTO, height=190)

    user_field = ft.TextField(label="نام کاربری Windscribe", dense=True)
    pass_field = ft.TextField(label="رمز عبور", password=True, can_reveal_password=True, dense=True)
    login_status = ft.Text("", size=12, color=pal.warn)
    login_card = ft.Container(
        visible=False,
        padding=12,
        bgcolor=pal.bg_card_alt,
        border_radius=12,
        border=ft.Border.all(1, pal.border),
        content=ft.Column([
            ft.Text("ورود یک‌باره به Windscribe (برای IP ثابت آمریکا)", weight=ft.FontWeight.BOLD, size=13),
            user_field,
            pass_field,
            ft.Button(content="ورود و ذخیره امن", icon=ft.Icons.LOGIN, on_click=lambda e: _do_login()),
            login_status,
        ], spacing=8),
    )

    def _load_cached_nodes() -> list[dict]:
        if NODES_CACHE_PATH.exists():
            try:
                data = json.loads(NODES_CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return data
            except Exception:
                pass
        return []

    def _save_cached_nodes(nodes: list[dict]) -> None:
        try:
            NODES_CACHE_PATH.write_text(json.dumps(nodes, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _refresh_us_nodes() -> None:
        stored = store.load()
        if not stored or not stored.session_auth_hash:
            login_card.visible = True
            page.update()
            return
        login_card.visible = False

        def _worker():
            us_list = []
            try:
                sess = ws.get_session(stored.session_auth_hash)
                state["sess"] = sess
                locs = ws.get_mobile_server_list(sess)
                for loc in locs:
                    if loc.name.strip().upper().startswith("US") or "united states" in loc.name.lower():
                        for dc in loc.datacenters:
                            if not (sess.is_premium or not dc.pro_only):
                                continue
                            for n in dc.wg_nodes:
                                ip_ep = n.ip3 or n.endpoint_ip
                                if ip_ep and n.wg_pubkey:
                                    us_list.append({
                                        "country": loc.name,
                                        "dc_id": dc.id,
                                        "name": f"{loc.name} - {dc.display_name}",
                                        "ip": ip_ep,
                                        "port": 80 if n.ip3 else 443,
                                        "hostname": n.hostname,
                                        "pubkey": n.wg_pubkey,
                                        "ping": -1,
                                    })
                if us_list:
                    _save_cached_nodes(us_list)
            except Exception as ex:
                us_list = _load_cached_nodes()
                if not us_list:
                    status_txt.value = f"خطا در دریافت لیست سرورها: {ex}"
                    page.update()
                    return

            state["us_nodes"] = us_list
            saved = last_location.load()
            if saved:
                _, dc_id = saved
                match = next((x for x in us_list if x.get("dc_id") == dc_id), None)
                if match:
                    state["selected_node"] = match
            if not state["selected_node"] and us_list:
                state["selected_node"] = us_list[0]
            _render_us_nodes()

        threading.Thread(target=_worker, daemon=True).start()

    def _render_us_nodes() -> None:
        nodes_col.controls.clear()
        sel = state.get("selected_node")
        for node in state["us_nodes"][:20]:
            is_sel = sel and sel["ip"] == node["ip"]
            p = node.get("ping", -1)
            p_txt = f"{p} ms" if p > 0 else "—"
            nodes_col.controls.append(
                ft.Container(
                    padding=10,
                    border_radius=10,
                    bgcolor=pal.accent_glow if is_sel else pal.bg_card_alt,
                    border=ft.Border.all(1, pal.accent if is_sel else pal.border),
                    on_click=lambda e, n=node: _select_node(n),
                    content=ft.Row([
                        ft.Text(f"🇺🇸 {node['name']}", size=13, expand=True, color=pal.text_primary),
                        ft.Text(node["ip"], size=11, color=pal.text_secondary),
                        ft.Text(p_txt, size=12, weight=ft.FontWeight.BOLD, color=pal.accent if p > 0 else pal.text_secondary),
                    ]),
                )
            )
        page.update()

    def _select_node(node: dict) -> None:
        state["selected_node"] = node
        last_location.save(node.get("country", "US"), int(node.get("dc_id", 0)))
        _render_us_nodes()

    def _do_login() -> None:
        u, p = (user_field.value or "").strip(), (pass_field.value or "").strip()
        if not u or not p:
            login_status.value = "نام کاربری و رمز عبور را وارد کنید."
            page.update()
            return
        login_status.value = "در حال ورود..."
        page.update()

        def _worker():
            try:
                tok = ws.request_auth_token(u, p)
                sess = ws.create_session(u, p, tok.token, None, None, None, None)
                creds = ws.get_server_credentials(sess.session_auth_hash)
                store.save(StoredSecrets(sess.username or u, sess.session_auth_hash, creds.username, creds.password))
                login_status.value = "ورود موفق!"
                _refresh_us_nodes()
            except Exception as ex:
                login_status.value = f"خطا: {ex}"
                page.update()

        threading.Thread(target=_worker, daemon=True).start()

    def _do_race(e=None) -> None:
        if not state["us_nodes"]:
            return
        race_btn.disabled = True
        race_btn.content = "در حال تست سرعت نودهای آمریکا..."
        page.update()

        def _worker():
            targets = [f"{n['ip']}:{n['port']}" for n in state["us_nodes"]]
            res = race_targets(targets, timeout_ms=1500)
            for n in state["us_nodes"]:
                key = f"{n['ip']}:{n['port']}"
                n["ping"] = res.get(key, -1)
            state["us_nodes"].sort(key=lambda x: x["ping"] if x["ping"] > 0 else 99999)
            if state["us_nodes"] and state["us_nodes"][0]["ping"] > 0:
                state["selected_node"] = state["us_nodes"][0]
                last_location.save(state["selected_node"].get("country", "US"), int(state["selected_node"].get("dc_id", 0)))
            race_btn.disabled = False
            race_btn.content = BTN_RACE
            _render_us_nodes()

        threading.Thread(target=_worker, daemon=True).start()

    def _connect_us(e=None) -> None:
        if state["connected"]:
            engine.stop()
            state["connected"] = False
            state["active_ip"] = "—"
            status_txt.value = STATUS_DISCONNECTED
            status_txt.color = pal.text_secondary
            ip_txt.value = "IP ثابت فعلی: —"
            connect_btn.content = BTN_CONNECT
            connect_btn.bgcolor = pal.accent
            page.update()
            return

        if state["connecting"]:
            return
        stored = store.load()
        if not stored or not stored.session_auth_hash:
            login_card.visible = True
            page.update()
            return
        if not state["us_nodes"]:
            state["us_nodes"] = _load_cached_nodes()
        if not state["us_nodes"]:
            status_txt.value = "در حال دریافت لیست سرورهای آمریکا..."
            page.update()
            _refresh_us_nodes()
            return

        state["connecting"] = True
        connect_btn.content = BTN_CONNECTING
        connect_btn.disabled = True
        status_txt.value = "در حال راه‌اندازی تونل ضدنشت و اتصال به IP ثابت آمریکا..."
        status_txt.color = pal.warn
        page.update()

        def _worker():
            try:
                priv, pub, dev = get_or_create_wg_keys(ENGINE_EXE, WG_KEYS_PATH)
                init_res = ws.wg_init(stored.session_auth_hash, pub, dev)

                mode = settings.get("mode", "proxy")
                if mode == "tun" and not is_admin():
                    mode = "proxy"

                if all(n.get("ping", -1) <= 0 for n in state["us_nodes"]):
                    status_txt.value = "در حال یافتن سریع‌ترین سرور آمریکا..."
                    page.update()
                    targets = [f"{n['ip']}:{n['port']}" for n in state["us_nodes"]]
                    res = race_targets(targets, timeout_ms=1200)
                    for n in state["us_nodes"]:
                        n["ping"] = res.get(f"{n['ip']}:{n['port']}", -1)
                    state["us_nodes"].sort(key=lambda x: x["ping"] if x["ping"] > 0 else 99999)
                    if state["us_nodes"] and state["us_nodes"][0]["ping"] > 0:
                        state["selected_node"] = state["us_nodes"][0]

                sel = state["selected_node"] or state["us_nodes"][0]
                others = [n for n in state["us_nodes"] if n.get("ip") != sel.get("ip")]
                # Prioritize lowest ping, port-80 AmneziaWG, and East/Central US on failover
                others.sort(key=lambda n: (
                    n["ping"] if n.get("ping", -1) > 0 else 99999,
                    0 if n.get("port") == 80 else 1,
                    0 if ("Atlanta" in n.get("name", "") or "Dallas" in n.get("name", "") or "New York" in n.get("name", "") or "Miami" in n.get("name", "")) else 1,
                ))
                candidates = [sel] + others[:4]

                last_err = "عدم دریافت پاسخ از تونل"
                connected_node = None
                rep = None
                for idx, node in enumerate(candidates):
                    try:
                        status_txt.value = (
                            f"در حال اتصال به {node['name']}..."
                            if idx == 0
                            else f"تلاش خودکار روی سرور جایگزین ({node['name']})..."
                        )
                        page.update()
                        conn_res = ws.wg_connect(stored.session_auth_hash, pub, node["hostname"], dev)
                        relay_host, local_port = engine.start_amnezia_relay(node["ip"], node["port"], obfs=5)
                        cfg = build_wireguard_config(
                            private_key=priv,
                            local_ipv4=conn_res.address.split("/")[0],
                            peer_public_key=node["pubkey"],
                            endpoint_host=relay_host,
                            endpoint_port=local_port,
                            log_path=str(LOG_PATH),
                            app_process_names=["armanpro-core.exe", "sing-box.exe"],
                            mode=mode,
                            bypass_iran=settings.get("bypass_iran", True),
                            preshared_key=init_res.preshared_key,
                        )
                        engine.start(cfg, mode=mode, set_sys_proxy=(mode == "proxy"))
                        audit_port = PROXY_PORT if mode == "proxy" else PROBE_PORT
                        rep = run_leak_and_speed_audit(use_proxy=True, proxy_port=audit_port, measure_speed=False)
                        if rep.ipv4:
                            connected_node = node
                            break
                        last_err = rep.error or last_err
                        engine.stop()
                    except Exception as ex:
                        last_err = str(ex)
                        engine.stop()

                if not connected_node or not rep or not rep.ipv4:
                    raise RuntimeError(last_err)

                state["selected_node"] = connected_node
                state["connected"] = True
                state["connected_at"] = time.monotonic()
                state["active_ip"] = rep.ipv4
                status_txt.value = f"{STATUS_CONNECTED} ({connected_node['name']})"
                status_txt.color = pal.accent
                ip_txt.value = f"IP ثابت آمریکا: {rep.ipv4} ({rep.country})"
                connect_btn.content = BTN_DISCONNECT
                connect_btn.bgcolor = pal.danger
                leak_result_txt.value = f"IPv4: {rep.ipv4} | IPv6: {'نشت!' if rep.ipv6_leaked else 'مسدود (امن)'} | DNS: {'امن (DoH)' if rep.dns_secure else 'هشدار'}"
            except Exception as ex:
                engine.stop()
                status_txt.value = f"خطای اتصال: {ex}"
                status_txt.color = pal.danger
                connect_btn.content = BTN_CONNECT
                connect_btn.bgcolor = pal.accent
            finally:
                state["connecting"] = False
                connect_btn.disabled = False
                page.update()

        threading.Thread(target=_worker, daemon=True).start()

    def _run_leak_test(e=None) -> None:
        leak_btn.disabled = True
        leak_result_txt.value = "در حال تست نشت IPv4 / IPv6 / DNS و سرعت دانلود..."
        page.update()

        def _worker():
            audit_port = PROXY_PORT if engine.mode == "proxy" else PROBE_PORT
            rep = run_leak_and_speed_audit(use_proxy=engine.running, proxy_port=audit_port, measure_speed=True)
            if rep.error:
                leak_result_txt.value = f"خطا در تست: {rep.error}"
            else:
                badge = "✅ بدون نشت" if rep.zero_leaks else "⚠️ نیاز به بررسی"
                leak_result_txt.value = (
                    f"{badge} | IP: {rep.ipv4} ({rep.country}) | "
                    f"IPv6: {'نشت' if rep.ipv6_leaked else 'مسدود'} | "
                    f"سرعت: {rep.speed_mbps} Mbps"
                )
            leak_btn.disabled = False
            page.update()

        threading.Thread(target=_worker, daemon=True).start()

    def _probe_v2ray(e=None) -> None:
        nodes = parse_links(v2_input.value or "")
        if not nodes:
            return
        v2_col.controls = [ft.Text("در حال تست واقعی تونل V2Ray...", color=pal.warn)]
        page.update()

        def _worker():
            res = probe_v2ray_nodes(nodes, ENGINE_EXE)
            state["v2ray_nodes"] = res
            v2_col.controls.clear()
            for r in res:
                tag = r.get("tag", "Node")
                ms = r.get("ping_ms", -1)
                v2_col.controls.append(
                    ft.Container(
                        padding=8,
                        border_radius=8,
                        bgcolor=pal.bg_card_alt,
                        border=ft.Border.all(1, pal.border),
                        on_click=lambda ev, n=r: _connect_v2ray_node(n),
                        content=ft.Row([
                            ft.Text(tag, expand=True, size=12),
                            ft.Text(f"{ms} ms" if ms > 0 else "خطا", color=pal.accent if ms > 0 else pal.danger, size=12),
                        ]),
                    )
                )
            page.update()

        threading.Thread(target=_worker, daemon=True).start()

    def _connect_v2ray_node(node: dict) -> None:
        def _worker():
            try:
                mode = settings.get("mode", "proxy")
                if mode == "tun" and not is_admin():
                    mode = "proxy"
                host = node.get("server", "")
                resolved_list = resolve_hosts([host]) if host else []
                resolved = resolved_list[0] if resolved_list else None
                cfg = build_v2ray_config(
                    node, str(LOG_PATH), ["armanpro-core.exe", "sing-box.exe"],
                    mode=mode, bypass_iran=settings.get("bypass_iran", True), resolved=resolved,
                )
                engine.start(cfg, mode=mode, set_sys_proxy=(mode == "proxy"))
                state["connected"] = True
                state["connected_at"] = time.monotonic()
                status_txt.value = f"{STATUS_CONNECTED} (V2Ray: {node.get('tag', '')})"
                status_txt.color = pal.accent
                connect_btn.content = BTN_DISCONNECT
                connect_btn.bgcolor = pal.danger
                page.update()
            except Exception as ex:
                status_txt.value = f"خطا: {ex}"
                status_txt.color = pal.danger
                page.update()

        threading.Thread(target=_worker, daemon=True).start()

    connect_btn.on_click = _connect_us
    race_btn.on_click = _do_race
    leak_btn.on_click = _run_leak_test

    us_tab_content = ft.Column([login_card, race_btn, nodes_col], spacing=10)
    v2_tab_content = ft.Column([
        v2_input,
        ft.Button(content="تست و اتصال V2Ray", icon=ft.Icons.SEARCH, on_click=_probe_v2ray),
        v2_col,
    ], spacing=8)

    mode_dd = ft.Dropdown(
        label="حالت تونل (TUN برای کل سیستم و بدون نشت WebRTC نیازمند Run as Admin است)",
        value=settings.get("mode", "proxy"),
        options=[
            ft.dropdown.Option("proxy", "System Proxy (سریع و بدون نیاز به Admin)"),
            ft.dropdown.Option("tun", "TUN + WFP Guard (ضدنشت کامل کل سیستم)"),
        ],
        on_select=lambda e: (settings.update({"mode": e.control.value}), _save_settings(settings)),
    )
    bypass_sw = ft.Switch(
        label="عبور مستقیم سایت‌های ایرانی (.ir)",
        value=settings.get("bypass_iran", True),
        on_change=lambda e: (settings.update({"bypass_iran": e.control.value}), _save_settings(settings)),
    )
    settings_tab_content = ft.Column([mode_dd, bypass_sw], spacing=12)

    tabs = ft.Tabs(
        length=3,
        selected_index=0,
        expand=True,
        content=ft.Column([
            ft.TabBar(tabs=[
                ft.Tab(label=TAB_US_STATIC),
                ft.Tab(label=TAB_V2RAY),
                ft.Tab(label=TAB_SETTINGS),
            ]),
            ft.TabBarView(
                expand=True,
                controls=[
                    ft.Container(padding=10, content=us_tab_content),
                    ft.Container(padding=10, content=v2_tab_content),
                    ft.Container(padding=10, content=settings_tab_content),
                ],
            ),
        ], expand=True),
    )

    header_card = ft.Container(
        padding=16,
        border_radius=16,
        bgcolor="#B80C1A24" if settings.get("dark", True) else pal.bg_card,
        border=ft.Border.all(1, pal.border),
        content=ft.Column([
            ft.Row([
                ft.Column([
                    ft.Text(APP_HEADER, size=22, weight=ft.FontWeight.BOLD, color=pal.text_primary),
                    ft.Text(APP_SUBHEADER, size=12, color=pal.text_secondary),
                ], expand=True),
                ft.Icon(ft.Icons.SHIELD, color=pal.accent, size=34),
            ]),
            ft.Divider(height=8, color=pal.border),
            status_txt,
            ip_txt,
            ft.Row([timer_txt, speed_txt], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
            ft.Row([
                ft.Chip(label=ft.Text(BADGE_DNS, size=10)),
                ft.Chip(label=ft.Text(BADGE_IPV6, size=10)),
                ft.Chip(label=ft.Text(BADGE_MTU, size=10)),
            ], wrap=True, spacing=4),
            connect_btn,
            leak_btn,
            leak_result_txt,
        ], spacing=8),
    )

    page.padding = 0
    fg = ft.Container(
        expand=True,
        padding=14,
        gradient=ft.LinearGradient(
            begin=ft.Alignment.TOP_CENTER,
            end=ft.Alignment.BOTTOM_CENTER,
            colors=["#38060D12", "#68060D12"],
        ),
        content=ft.Column([header_card, tabs], expand=True, spacing=10),
    )
    if BG_IMAGE_PATH.exists():
        page.add(
            ft.Stack(
                expand=True,
                controls=[
                    ft.Image(
                        src=str(BG_IMAGE_PATH),
                        fit=ft.BoxFit.COVER,
                        left=0,
                        right=0,
                        top=0,
                        bottom=0,
                    ),
                    fg,
                ],
            )
        )
    else:
        page.add(fg)
    _refresh_us_nodes()

    def _stats_loop() -> None:
        while True:
            time.sleep(1.0)
            if state["connected"]:
                elapsed = int(time.monotonic() - state["connected_at"])
                h, m, s = elapsed // 3600, (elapsed % 3600) // 60, elapsed % 60
                timer_txt.value = f"{h:02d}:{m:02d}:{s:02d}"
                up, down = engine.poll_traffic_snapshot()
                speed_txt.value = f"↓ {_fmt_speed(down)}   |   ↑ {_fmt_speed(up)}"
                try:
                    page.update()
                except Exception:
                    break

    threading.Thread(target=_stats_loop, daemon=True).start()
