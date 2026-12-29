# -*- coding: utf-8 -*-
"""
blueops.core.platform_info —— 操作系统识别与主机基础信息采集
功能: 自动识别 Windows(10/11/Server 2016/2019/2022, 按 Build 号精确区分) 与
      Linux 发行版(CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04, 读取 /etc/os-release),
      采集主机名/IP/内核/CPU/内存/启动时间/时区等, 供各模块适配命令与日志路径
依赖: 标准库 (Windows: winreg/ctypes)
适配: Windows / Linux
"""
from __future__ import annotations

import os
import platform
import socket
import time

from .runner import run

IS_WIN = os.name == "nt"
OS = "windows" if IS_WIN else "linux"

_WIN_SERVER_BUILDS = {14393: "Windows Server 2016", 17763: "Windows Server 2019", 20348: "Windows Server 2022"}


def os_release() -> dict:
    data = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if "=" in line:
                        k, v = line.rstrip().split("=", 1)
                        data[k] = v.strip('"')
            break
    return data


def linux_family() -> str:
    """rhel / debian / other —— 决定日志路径 (secure vs auth.log) 与包管理器"""
    r = os_release()
    ids = (r.get("ID", "") + " " + r.get("ID_LIKE", "")).lower()
    if any(x in ids for x in ("rhel", "centos", "fedora", "rocky", "alma", "anolis", "kylin", "openeuler")):
        return "rhel"
    if any(x in ids for x in ("debian", "ubuntu", "uos", "deepin")):
        return "debian"
    return "other"


def windows_product() -> dict:
    info = {"name": platform.platform(), "build": 0, "edition": "", "display": ""}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            def q(n, d=""):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return d
            name = q("ProductName", "Windows")
            build = int(q("CurrentBuild", "0") or 0)
            info.update(build=build, edition=q("EditionID"), display=q("DisplayVersion", q("ReleaseId")))
            if "Server" in name and build in _WIN_SERVER_BUILDS:
                name = _WIN_SERVER_BUILDS[build] + " " + q("EditionID")
            elif "Server" not in name and build >= 22000:
                name = name.replace("Windows 10", "Windows 11")
            info["name"] = name
    except Exception:
        pass
    return info


def is_server() -> bool:
    if IS_WIN:
        return "Server" in windows_product()["name"]
    return True


def local_ips() -> list[str]:
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(res[4][0])
    except Exception:
        pass
    if not IS_WIN:
        r = run(["hostname", "-I"], timeout=5)
        ips.update(x for x in r.out.split() if "." in x)
    return sorted(ip for ip in ips if not ip.startswith("127."))


def _mem_total_mb() -> int:
    try:
        if IS_WIN:
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("m", ctypes.c_ulong), ("t", ctypes.c_ulonglong),
                            ("a", ctypes.c_ulonglong), ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong),
                            ("tv", ctypes.c_ulonglong), ("av", ctypes.c_ulonglong), ("ae", ctypes.c_ulonglong)]
            ms = MS()
            ms.l = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
            return ms.t // 1048576
        with open("/proc/meminfo") as fh:
            return int(fh.readline().split()[1]) // 1024
    except Exception:
        return 0


def _boot_time() -> str:
    try:
        if IS_WIN:
            import ctypes
            ms = ctypes.windll.kernel32.GetTickCount64()
            return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - ms / 1000))
        with open("/proc/stat") as fh:
            for line in fh:
                if line.startswith("btime"):
                    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(line.split()[1])))
    except Exception:
        pass
    return ""


def collect() -> dict:
    if IS_WIN:
        wp = windows_product()
        os_name = f"{wp['name']} {wp['display']}".strip()
        kernel = f"NT {platform.version()} (Build {wp['build']})"
    else:
        rel = os_release()
        os_name = rel.get("PRETTY_NAME", "Linux")
        kernel = platform.release()
    return {
        "hostname": socket.gethostname(),
        "os_type": OS,
        "os_name": os_name,
        "kernel": kernel,
        "arch": platform.machine(),
        "ips": local_ips(),
        "cpu_count": os.cpu_count() or 0,
        "mem_total_mb": _mem_total_mb(),
        "boot_time": _boot_time(),
        "timezone": time.strftime("%Z %z"),
        "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "family": "windows" if IS_WIN else linux_family(),
    }
