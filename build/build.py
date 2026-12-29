# -*- coding: utf-8 -*-
"""
build/build.py —— Nuitka 单文件一键编译
功能: 生成内嵌资源 → Nuitka --onefile 编译 → 删除 _embedded.py 明文中间产物
      Windows 产物: dist/BlueOps-Toolkit.exe (内嵌 UAC 管理员清单, 双击即请求提权)
      Linux   产物: dist/BlueOps-Toolkit     (ELF; 建议在 CentOS 7 / glibc 2.17 上编译以兼容全部目标系统)
用法: python build/build.py --owner "张三-应急组" [--jobs 8] [--keep-embedded]
依赖: nuitka>=2.0, ordered-set, zstandard (onefile 压缩); Windows 需 MSVC 2022 / Linux 需 gcc + patchelf
适配: 构建机 Windows / Linux
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
IS_WIN = os.name == "nt"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--owner", default="internal")
    ap.add_argument("--jobs", default=str(os.cpu_count() or 4))
    ap.add_argument("--keep-embedded", action="store_true", help="保留 blueops/_embedded.py (调试用)")
    a = ap.parse_args()

    subprocess.check_call([sys.executable, os.path.join(ROOT, "build", "gen_embedded.py"), "--owner", a.owner])
    name = "BlueOps-Toolkit.exe" if IS_WIN else "BlueOps-Toolkit"
    cmd = [
        sys.executable, "-m", "nuitka", "main.py",
        "--onefile", "--assume-yes-for-downloads",
        f"--output-dir={os.path.join(ROOT, 'dist')}", f"--output-filename={name}",
        "--include-package=blueops",
        "--python-flag=no_site,no_docstrings,no_asserts,-OO",
        "--nofollow-import-to=tkinter,unittest,pydoc,doctest,lib2to3,idlelib,test,distutils,setuptools,pip",
        "--onefile-tempdir-spec={TEMP}/.bo_{PID}_{TIME}",
        f"--jobs={a.jobs}", "--lto=yes", "--remove-output",
        "--company-name=BlueOps", "--product-name=BlueOps-Toolkit", "--file-version=1.0.0.0", "--product-version=1.0.0.0",
        "--file-description=Blue Team Incident Response Toolkit",
    ]
    if IS_WIN:
        cmd += ["--windows-uac-admin", "--windows-console-mode=force", "--msvc=latest"]
    else:
        cmd += ["--static-libpython=no"]
    print("[*] " + " ".join(cmd))
    try:
        subprocess.check_call(cmd, cwd=ROOT)
    finally:
        emb = os.path.join(ROOT, "blueops", "_embedded.py")
        if not a.keep_embedded and os.path.exists(emb):
            os.remove(emb)
            print("[+] 已清理中间产物 blueops/_embedded.py")
    print(f"[+] 编译完成: {os.path.join(ROOT, 'dist', name)}")


if __name__ == "__main__":
    main()
