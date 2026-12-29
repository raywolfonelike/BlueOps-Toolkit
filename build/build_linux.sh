#!/usr/bin/env bash
# BlueOps-Toolkit Linux 单文件可执行程序一键打包
# 使用 python-build-standalone (glibc 2.17 基线) + PyInstaller, 产物可在 CentOS 7+/Ubuntu 16.04+/麒麟/统信 等无 Python 环境运行
# 用法: bash build/build_linux.sh [归属人]
set -euo pipefail
cd "$(dirname "$0")/.."
OWNER="${1:-internal}"
PBS=/tmp/blueops_pbs
ARCH=$(uname -m)
if [ ! -x "$PBS/python/bin/pyinstaller" ]; then
  mkdir -p "$PBS"
  curl -fsSL -o "$PBS/py.tgz" "https://github.com/astral-sh/python-build-standalone/releases/download/20241016/cpython-3.11.10+20241016-${ARCH}-unknown-linux-gnu-install_only.tar.gz"
  tar xzf "$PBS/py.tgz" -C "$PBS"
  "$PBS/python/bin/python3" -m pip install -q pyinstaller==6.11.1
fi
trap 'rm -f blueops/_embedded.py BlueOps-Toolkit.spec; rm -rf build/BlueOps-Toolkit' EXIT
find . -name __pycache__ -prune -exec rm -r {} +
"$PBS/python/bin/python3" build/gen_embedded.py --owner "$OWNER" --os linux
"$PBS/python/bin/pyinstaller" --onefile --clean --noconfirm --name BlueOps-Toolkit \
  --collect-submodules blueops --exclude-module tkinter --strip main.py
echo "[+] 完成: $(pwd)/dist/BlueOps-Toolkit   (部署: chmod +x 后 sudo ./BlueOps-Toolkit)"
