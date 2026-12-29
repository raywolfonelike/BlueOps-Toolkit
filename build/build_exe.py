# -*- coding: utf-8 -*-
"""
build/build_exe.py —— PyInstaller 单文件一键打包 (Windows / Linux 通用)
功能: 检查环境 → 安装 PyInstaller (自动切换国内镜像) → 生成内嵌资源 → 打包单文件 → 清理中间产物
      全程输出同时写入 build/build_<os>.log, 失败时可直接把日志发给维护者
用法: python build/build_exe.py [--owner 领用人] [--skip-pip]
产物: Windows dist/BlueOps-Toolkit.exe (内嵌 UAC 管理员清单) / Linux dist/BlueOps-Toolkit
依赖: Python 3.8+ (仅构建机需要, 目标服务器无需 Python)
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
IS_WIN = os.name == "nt"
OS_TAG = "windows" if IS_WIN else "linux"
NAME = "BlueOps-Toolkit"
EXE = NAME + (".exe" if IS_WIN else "")
LOG_PATH = os.path.join(ROOT, "build", f"build_{OS_TAG}.log")
PIP_INDEXES = [
    None,
    "https://pypi.tuna.tsinghua.edu.cn/simple",
    "https://mirrors.aliyun.com/pypi/simple",
]

_log = None


def log(msg: str = "") -> None:
    print(msg, flush=True)
    if _log:
        _log.write(msg + "\n")
        _log.flush()


def run(cmd: list[str], cwd: str = ROOT) -> int:
    log("[$] " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdout is not None
    for raw in proc.stdout:
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            line = raw.decode("mbcs" if IS_WIN else "latin-1", errors="replace")
        log("    " + line.rstrip())
    return proc.wait()


def pyinstaller_spec() -> str:
    if sys.version_info >= (3, 14):
        return "pyinstaller>=6.16"
    return "pyinstaller==6.11.1"


def ensure_pyinstaller() -> bool:
    try:
        import PyInstaller  # noqa: F401
        log(f"[+] 已安装 PyInstaller {PyInstaller.__version__}")
        return True
    except ImportError:
        pass
    for idx in PIP_INDEXES:
        cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", pyinstaller_spec()]
        if idx:
            cmd += ["-i", idx, "--trusted-host", idx.split("/")[2]]
        log(f"[*] 安装 PyInstaller ({idx or '默认源'}) ...")
        if run(cmd) == 0:
            return True
        log("[!] 安装失败, 尝试下一个镜像")
    return False


def clean_pycache() -> None:
    for base, dirs, _ in os.walk(os.path.join(ROOT, "blueops")):
        for d in list(dirs):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(base, d), ignore_errors=True)
                dirs.remove(d)


def main() -> int:
    global _log
    ap = argparse.ArgumentParser()
    ap.add_argument("--owner", default="internal", help="领用人/分发对象, 写入水印")
    ap.add_argument("--skip-pip", action="store_true", help="跳过 PyInstaller 安装检查")
    a = ap.parse_args()

    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    _log = open(LOG_PATH, "w", encoding="utf-8")
    log(f"=== BlueOps-Toolkit 构建 {time.strftime('%Y-%m-%d %H:%M:%S')} ===")
    log(f"[i] Python   : {sys.version.split()[0]} ({sys.executable})")
    log(f"[i] 平台     : {OS_TAG}  项目目录: {ROOT}")
    log(f"[i] 领用人   : {a.owner}")

    if sys.version_info < (3, 8):
        log("[x] 需要 Python 3.8 及以上版本")
        return 2
    if not os.path.isfile(os.path.join(ROOT, "main.py")):
        log("[x] 未找到 main.py, 请保持解压后的目录结构不变")
        return 2
    if not a.skip_pip and not ensure_pyinstaller():
        log("[x] PyInstaller 安装失败, 请检查网络或手动执行: python -m pip install " + pyinstaller_spec())
        return 3

    embedded = os.path.join(ROOT, "blueops", "_embedded.py")
    work = tempfile.mkdtemp(prefix="blueops_build_")
    dist = os.path.join(ROOT, "dist")
    target = os.path.join(dist, EXE)
    try:
        clean_pycache()
        log("[*] 生成内嵌资源 ...")
        if run([sys.executable, os.path.join("build", "gen_embedded.py"), "--owner", a.owner, "--os", OS_TAG]) != 0:
            log("[x] 内嵌资源生成失败")
            return 4

        if os.path.exists(target):
            try:
                os.remove(target)
            except OSError:
                log(f"[x] 无法覆盖 {target}, 请先关闭正在运行的 {EXE}")
                return 5

        cmd = [
            sys.executable, "-m", "PyInstaller", "--onefile", "--clean", "--noconfirm",
            "--name", NAME, "--distpath", dist, "--workpath", os.path.join(work, "work"),
            "--specpath", work, "--collect-submodules", "blueops", "--exclude-module", "tkinter",
            "--paths", ROOT, os.path.join(ROOT, "main.py"),
        ]
        if IS_WIN:
            cmd[4:4] = ["--console", "--uac-admin"]
        else:
            cmd[4:4] = ["--strip"]
        log("[*] 打包单文件可执行程序 (约 1-3 分钟) ...")
        if run(cmd) != 0 or not os.path.isfile(target):
            log("[x] PyInstaller 打包失败, 详见上方输出")
            log("    常见原因: 杀毒软件拦截/删除了 dist 下的 exe, 请将项目目录加入白名单后重试")
            return 6
    finally:
        if os.path.exists(embedded):
            os.remove(embedded)
        shutil.rmtree(work, ignore_errors=True)

    size = os.path.getsize(target) / 1024 / 1024
    log("")
    log(f"[+] 构建成功: {target}  ({size:.1f} MB)")
    if IS_WIN:
        log("    部署: 将 BlueOps-Toolkit.exe 与 tools\\ 目录一起拷贝到目标服务器, 双击即请求管理员权限运行 (无需 Python)")
    else:
        log("    部署: chmod +x BlueOps-Toolkit && sudo ./BlueOps-Toolkit (无需 Python)")
    log(f"    日志: {LOG_PATH}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        log("[x] 已取消")
        code = 130
    except Exception as e:  # noqa: BLE001
        import traceback
        log("[x] 构建过程异常: " + repr(e))
        log(traceback.format_exc())
        code = 1
    sys.exit(code)
