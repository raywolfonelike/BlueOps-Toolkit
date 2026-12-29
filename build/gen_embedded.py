# -*- coding: utf-8 -*-
"""
build/gen_embedded.py —— 资源内嵌生成器 (仅构建机使用, 不进入发布物)
功能: 1) 随机生成本次构建密钥 (拆分为 K1 xor K2 两段, 不以明文出现在二进制中)
      2) resources/ 下所有文件 (规则/模板/字符串表/内置工具 tools/<os>/*) → zlib 压缩 → 认证加密 → base85
      3) 写出 blueops/_embedded.py, 由 Nuitka 编译为 C 常量进入单文件二进制
      4) 记录 BUILD_ID / OWNER 用于水印溯源, 同时把构建记录追加到 build/build_ledger.jsonl (请妥善保管)
用法: python build/gen_embedded.py --owner "张三-应急组" [--os windows|linux]
依赖: 标准库
适配: 构建机 Windows / Linux
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
import time
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from blueops.core import crypto  # noqa: E402

RES = os.path.join(ROOT, "resources")
OUT = os.path.join(ROOT, "blueops", "_embedded.py")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--owner", default=os.environ.get("BLUEOPS_OWNER", "internal"), help="使用者/分发对象标识, 写入水印")
    ap.add_argument("--os", choices=["windows", "linux"], default="windows" if os.name == "nt" else "linux",
                    help="目标平台, 仅内嵌对应平台的 resources/tools/<os>/ 工具")
    a = ap.parse_args()

    secret = secrets.token_bytes(32)
    k1 = secrets.token_bytes(32)
    k2 = bytes(x ^ y for x, y in zip(secret, k1))
    build_id = f"BO{time.strftime('%y%m%d%H%M')}-{secrets.token_hex(3).upper()}"

    blobs, total = {}, 0
    for root, _, files in os.walk(RES):
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, RES).replace("\\", "/")
            if f.startswith(".") or f == "README.md":
                continue
            if rel.startswith("tools/") and not rel.startswith(f"tools/{a.os}/"):
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            name = f"tools/{os.path.basename(rel)}" if rel.startswith("tools/") else rel
            blobs[name] = base64.b85encode(crypto.encrypt(zlib.compress(data, 9), secret)).decode()
            total += len(data)
            print(f"  + {name:<48} {len(data) / 1024:>8.1f} KB")

    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("# -*- coding: utf-8 -*-\n# 自动生成, 请勿手工修改, 请勿提交到代码仓库\n")
        fh.write(f"K1 = {k1.hex()!r}\nK2 = {k2.hex()!r}\nBUILD_ID = {build_id!r}\nOWNER = {a.owner!r}\n")
        fh.write("BLOBS = {\n")
        for k, v in blobs.items():
            fh.write(f"    {k!r}: {v!r},\n")
        fh.write("}\n")
    with open(os.path.join(ROOT, "build", "build_ledger.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"build_id": build_id, "owner": a.owner, "os": a.os, "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                             "secret": secret.hex()}, ensure_ascii=False) + "\n")
    print(f"[+] 已生成 {OUT}  资源 {len(blobs)} 个 / {total / 1048576:.2f} MB  BUILD_ID={build_id}  OWNER={a.owner}")


if __name__ == "__main__":
    main()
