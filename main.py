# -*- coding: utf-8 -*-
"""
BlueOps-Toolkit 启动入口 (Nuitka 编译入口文件)
功能: 调用 blueops.app.main; 兼容 Python 3.10+ 源码直接运行 与 Nuitka 单文件二进制
依赖: 标准库
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04
"""
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("BlueOps-Toolkit 需要 Python 3.10+ (编译版无需 Python)\n")
    sys.exit(2)

from blueops.app import main

if __name__ == "__main__":
    sys.exit(main())
