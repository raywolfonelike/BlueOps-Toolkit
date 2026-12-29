# -*- coding: utf-8 -*-
"""
blueops.config —— 运行配置
功能: 程序目录定位 (兼容 Nuitka onefile: 以 sys.argv[0] 为真实 exe 路径)、输出目录、
      可持久化的非敏感检测参数 (Web 目录/工作时间/业务端口白名单/阈值), 保存在用户配置目录
依赖: 标准库
适配: Windows (%APPDATA%\\BlueOps) / Linux (~/.config/blueops)
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from dataclasses import asdict, dataclass, field


def app_dir() -> str:
    return os.path.dirname(os.path.abspath(sys.argv[0]))


def user_conf_dir() -> str:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        path = os.path.join(base, "BlueOps")
    else:
        path = os.path.join(os.path.expanduser("~"), ".config", "blueops")
    os.makedirs(path, exist_ok=True)
    return path


@dataclass
class Settings:
    output_root: str = ""
    web_dirs: list = field(default_factory=list)
    extra_scan_dirs: list = field(default_factory=list)
    work_hour_start: int = 8
    work_hour_end: int = 20
    work_days: list = field(default_factory=lambda: [0, 1, 2, 3, 4])
    business_ports: list = field(default_factory=lambda: [22, 53, 80, 123, 443, 3389, 8080, 8443])
    brute_threshold: int = 10
    full_port_scan: bool = True
    log_days: int = 30
    file_recent_days: int = 15
    max_scan_files: int = 200000
    max_file_mb: int = 5
    log_max_mb: int = 200
    app_log_dirs: list = field(default_factory=list)      # 自定义应用日志目录 (如 /data/app/logs)
    chain_dirs: list = field(default_factory=list)        # 攻击链关联: 额外离线日志目录 (从其他主机拷回)
    web_users: list = field(default_factory=list)         # 额外的 Web/应用服务运行账号
    chain_window_hours: int = 6                           # 首次入侵后关联的时间窗口
    chain_max_mb: int = 200                               # 攻击链单日志解析上限 (取尾部)

    _path = ""

    @classmethod
    def load(cls) -> "Settings":
        path = os.path.join(user_conf_dir(), "settings.json")
        s = cls()
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    for k, v in json.load(fh).items():
                        if hasattr(s, k) and not k.startswith("_"):
                            setattr(s, k, v)
            except Exception:
                pass
        if not s.output_root:
            s.output_root = os.path.join(app_dir(), "BlueOps_Output")
        return s

    def save(self):
        path = os.path.join(user_conf_dir(), "settings.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({k: v for k, v in asdict(self).items() if not k.startswith("_")}, fh, ensure_ascii=False, indent=2)

    def session_dir(self, session_id: str) -> str:
        name = f"{socket.gethostname()}_{time.strftime('%Y%m%d_%H%M%S')}_{session_id[:6]}"
        path = os.path.join(self.output_root, name)
        os.makedirs(path, exist_ok=True)
        return path
