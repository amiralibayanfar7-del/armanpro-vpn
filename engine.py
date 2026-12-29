"""Process & tunnel engine manager for ArmanPro VPN.
Coordinates native Go armanpro-core (AmneziaWG relay + WFP leak guard) and sing-box.
"""
from __future__ import annotations

import ctypes
import json
import os
import random
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

from config_builder import PROXY_PORT, TUN_NAME
from paths import CLASH_API_ADDR, CONFIG_PATH, CORE_EXE, ENGINE_EXE, LOG_PATH, PID_PATH

_WIN_FLAGS = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED = 0x1000
_STILL_ACTIVE = 259


def _is_real_lan_ip(ip: str) -> bool:
    """Return True for physical LAN IPv4s, excluding TUN/FakeIP/APIPA/CGNAT virtual adapters."""
    if not ip or ip.startswith(("127.", "169.254.", "198.18.", "198.19.", "172.19.")):
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return a == 192 and b == 168 or a == 10 or (a == 172 and 16 <= b <= 31)


def _local_bind_ip() -> str:
    """Pick primary physical LAN IPv4 so sing-box (with auto_detect_interface) can reach the relay."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if _is_real_lan_ip(ip):
                return ip
        except OSError:
            pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if _is_real_lan_ip(ip):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _free_udp_port(bind_ip: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


class _FallbackPyRelay:
    """Fallback Python AmneziaWG relay used only if native Go armanpro-core.exe is absent."""

    def __init__(self, remote_host: str, remote_port: int, obfs_count: int = 5, bind_ip: str = "127.0.0.1"):
        self.remote = (remote_host, int(remote_port))
        self.obfs_count = obfs_count
        self.bind_ip = bind_ip
        self.local_port = _free_udp_port(bind_ip)
        self._stop = threading.Event()
        self._lsock: socket.socket | None = None
        self._rsock: socket.socket | None = None

    def start(self) -> tuple[str, int]:
        self._client_addr: tuple[str, int] | None = None
        self._lsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self._lsock.bind((self.bind_ip, self.local_port))
        self._lsock.settimeout(0.5)
        self._rsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._rsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self._rsock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self._rsock.connect(self.remote)
        self._rsock.settimeout(0.5)
        threading.Thread(target=self._local_to_remote, daemon=True).start()
        threading.Thread(target=self._remote_to_local, daemon=True).start()
        return self.bind_ip, self.local_port

    def _local_to_remote(self) -> None:
        last_obfs = 0.0
        while not self._stop.is_set():
            try:
                data, addr = self._lsock.recvfrom(65535)
                self._client_addr = addr
                now = time.monotonic()
                if self.obfs_count > 0 and (last_obfs == 0.0 or (len(data) >= 148 and data[0] == 1 and now - last_obfs > 0.25)):
                    last_obfs = now
                    for i in range(self.obfs_count):
                        pkt = bytearray(os.urandom(24 + (i * 17) % 49))
                        if 1 <= pkt[0] <= 4:
                            pkt[0] = 0x5A
                        self._rsock.send(bytes(pkt))
                        time.sleep(0.002)
                self._rsock.send(data)
            except socket.timeout:
                continue
            except OSError:
                break

    def _remote_to_local(self) -> None:
        while not self._stop.is_set():
            try:
                rdata = self._rsock.recv(65535)
                addr = self._client_addr
                if addr is not None:
                    self._lsock.sendto(rdata, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        for s in (self._lsock, self._rsock):
            if s:
                try:
                    s.close()
                except OSError:
                    pass


def is_admin() -> bool:
    if sys.platform != "win32":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _win_pid_alive(pid: int) -> bool:
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    h = ctypes.windll.kernel32.OpenProcess(_PROCESS_QUERY_LIMITED, False, pid)
    if not h:
        return False
    try:
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
        return code.value == _STILL_ACTIVE
    finally:
        ctypes.windll.kernel32.CloseHandle(h)


def _win_kill_pid(pid: int) -> None:
    if sys.platform != "win32":
        try:
            os.kill(pid, 15)
        except OSError:
            pass
        return
    h = ctypes.windll.kernel32.OpenProcess(_PROCESS_TERMINATE, False, pid)
    if h:
        try:
            ctypes.windll.kernel32.TerminateProcess(h, 1)
        finally:
            ctypes.windll.kernel32.CloseHandle(h)


def cleanup_orphan_engine() -> None:
    if PID_PATH.exists():
        try:
            pid = int(PID_PATH.read_text(encoding="utf-8").strip())
            if _win_pid_alive(pid):
                _win_kill_pid(pid)
        except Exception:
            pass
        try:
            PID_PATH.unlink(missing_ok=True)
        except OSError:
            pass


def set_windows_proxy(enable: bool, host: str = "127.0.0.1", port: int = PROXY_PORT) -> None:
    if sys.platform != "win32":
        return
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
        if enable:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}")
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.*;10.*;192.168.*;*.ir;<local>")
        else:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)
        wininet.InternetSetOptionW(0, 37, 0, 0)
    except Exception:
        pass


class EngineManager:
    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self._relay_proc: subprocess.Popen | None = None
        self._wfp_proc: subprocess.Popen | None = None
        self._py_relay: _FallbackPyRelay | None = None
        self.mode = "proxy"

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start_amnezia_relay(self, remote_host: str, remote_port: int, obfs: int = 5) -> tuple[str, int]:
        self.stop_relay()
        bind_ip = _local_bind_ip()
        local_port = _free_udp_port(bind_ip)
        if CORE_EXE.exists():
            cmd = [
                str(CORE_EXE), "relay",
                "-listen", f"{bind_ip}:{local_port}",
                "-remote", f"{remote_host}:{int(remote_port)}",
                "-obfs", str(obfs),
            ]
            self._relay_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, creationflags=_WIN_FLAGS,
            )
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if self._relay_proc.poll() is not None:
                    break
                line = self._relay_proc.stdout.readline() if self._relay_proc.stdout else ""
                if line.startswith("READY"):
                    return bind_ip, local_port
                time.sleep(0.05)
            return bind_ip, local_port
        self._py_relay = _FallbackPyRelay(remote_host, remote_port, obfs, bind_ip=bind_ip)
        return self._py_relay.start()

    def stop_relay(self) -> None:
        if self._relay_proc:
            try:
                self._relay_proc.terminate()
                self._relay_proc.wait(timeout=2)
            except Exception:
                try:
                    self._relay_proc.kill()
                except Exception:
                    pass
            self._relay_proc = None
        if self._py_relay:
            self._py_relay.stop()
            self._py_relay = None

    def _start_wfp_guard(self) -> None:
        if sys.platform != "win32" or not CORE_EXE.exists() or not is_admin():
            return
        programs = ",".join(str(p) for p in (ENGINE_EXE, CORE_EXE) if p.exists())
        cmd = [
            str(CORE_EXE), "wfp",
            "-iface-name", TUN_NAME,
            "-programs", programs,
            "-block-ipv6=true",
        ]
        try:
            self._wfp_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, creationflags=_WIN_FLAGS,
            )
        except Exception:
            self._wfp_proc = None

    def _stop_wfp_guard(self) -> None:
        if self._wfp_proc:
            try:
                self._wfp_proc.terminate()
                self._wfp_proc.wait(timeout=2)
            except Exception:
                try:
                    self._wfp_proc.kill()
                except Exception:
                    pass
            self._wfp_proc = None

    def _ensure_firewall_rule(self) -> None:
        """Allow sing-box.exe inbound TCP so mixed/system TUN stack runs at native kernel speed."""
        if sys.platform != "win32" or not is_admin() or not ENGINE_EXE.exists():
            return
        rule_name = "Shomboli VPN Engine"
        exe = str(ENGINE_EXE)
        try:
            out = subprocess.check_output(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}", "verbose"],
                stderr=subprocess.DEVNULL, text=True, creationflags=_WIN_FLAGS, timeout=3,
            )
            if exe.lower() in out.lower():
                return
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_WIN_FLAGS, timeout=3,
            )
        except Exception:
            pass
        try:
            subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=allow",
                    f"program={exe}", "enable=yes", "profile=any",
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_WIN_FLAGS, timeout=4,
            )
        except Exception:
            pass

    def start(self, config: dict, mode: str = "proxy", set_sys_proxy: bool = True) -> None:
        self.stop(keep_relay=True)
        self.mode = mode
        if not ENGINE_EXE.exists():
            raise FileNotFoundError(f"Missing sing-box.exe at {ENGINE_EXE}")
        if mode == "tun":
            self._ensure_firewall_rule()
        CONFIG_PATH.write_text(json.dumps(config, indent=2), encoding="utf-8")
        try:
            LOG_PATH.unlink(missing_ok=True)
        except OSError:
            pass
        env = os.environ.copy()
        env["GOGC"] = "200"
        self._proc = subprocess.Popen(
            [str(ENGINE_EXE), "run", "-c", str(CONFIG_PATH)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=_WIN_FLAGS,
        )
        PID_PATH.write_text(str(self._proc.pid), encoding="utf-8")

        # Wait up to 4s for engine to stay alive & open local port
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                tail = LOG_PATH.read_text(encoding="utf-8", errors="ignore")[-400:] if LOG_PATH.exists() else ""
                self.stop()
                raise RuntimeError(f"Engine exited early: {tail}")
            if mode == "proxy":
                try:
                    with socket.create_connection(("127.0.0.1", PROXY_PORT), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.08)
            else:
                time.sleep(0.35)
                if time.monotonic() + 2.8 > deadline:
                    break

        if mode == "proxy" and set_sys_proxy:
            set_windows_proxy(True)
        elif mode == "tun":
            self._start_wfp_guard()

    def stop(self, keep_relay: bool = False) -> None:
        self._stop_wfp_guard()
        if self.mode == "proxy":
            try:
                set_windows_proxy(False)
            except Exception:
                pass
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if not keep_relay:
            self.stop_relay()
        try:
            PID_PATH.unlink(missing_ok=True)
        except OSError:
            pass

    def poll_traffic_snapshot(self) -> tuple[int, int]:
        """Return (up_bytes_per_sec, down_bytes_per_sec) from sing-box clash_api."""
        if not self.running:
            return (0, 0)
        try:
            req = urllib.request.Request(f"http://{CLASH_API_ADDR}/traffic")
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                line = resp.readline().decode("utf-8", errors="ignore").strip()
                if line:
                    d = json.loads(line)
                    return (int(d.get("up", 0)), int(d.get("down", 0)))
        except Exception:
            pass
        return (0, 0)
