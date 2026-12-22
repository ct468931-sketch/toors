#!/usr/bin/env python
"""启动 SQLi 工具的赛博朋克 Web 控制台。

用法:
    python webui.py                     # http://127.0.0.1:8770/
    python webui.py --port 8780 --open
    python webui.py --selftest          # 只做环境自检，不启动服务
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import time
import traceback

# 保证从任意目录运行都能 import 到 sqlitool
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

LOG_PATH = os.path.join(_HERE, "webui.log")


def _log(message: str) -> None:
    """独立实现的日志落盘：即使 sqlitool 导入失败，也能记下失败原因。"""
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as handle:
            handle.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")
    except OSError:
        pass


def _check(name: str, func) -> bool:
    """跑一项检查并打印结果，返回是否通过。"""
    try:
        detail = func()
    except Exception as exc:                     # noqa: BLE001 - 自检需要兜住一切
        print(f"  [FAIL] {name}")
        print(f"         -> {type(exc).__name__}: {exc}")
        return False
    suffix = f"  {detail}" if detail else ""
    print(f"  [ OK ] {name}{suffix}")
    return True


def selftest(host: str, port: int) -> int:
    """环境自检：依赖、文件、端口、DVWA 是否可达。"""
    print("=" * 64)
    print("  SQLi + Brute Console 自检")
    print("=" * 64)
    print(f"  python : {sys.version.split()[0]}  ({sys.executable})")
    print(f"  cwd    : {os.getcwd()}")
    print(f"  log    : {LOG_PATH}")
    print("-" * 64)

    ok = True

    def check_version():
        if sys.version_info < (3, 8):
            raise RuntimeError(f"需要 Python 3.8+，当前 {sys.version.split()[0]}")
        return f">= 3.8"

    ok &= _check("Python 版本", check_version)

    def check_requests():
        import requests
        return f"requests {requests.__version__}"

    ok &= _check("依赖 requests", check_requests)

    def check_pkg():
        from sqlitool import __version__
        return f"sqlitool v{__version__}"

    ok &= _check("导入 sqlitool", check_pkg)

    def check_webapp():
        from sqlitool.webapp import DEFAULT_PORT, INDEX_FILE
        if not os.path.isfile(INDEX_FILE):
            raise FileNotFoundError(f"界面文件不存在: {INDEX_FILE}")
        size = os.path.getsize(INDEX_FILE)
        return f"index.html {size} 字节, 默认端口 {DEFAULT_PORT}"

    ok &= _check("导入 webapp / 界面文件", check_webapp)

    def check_cli():
        from sqlitool.cli import run_level
        from sqlitool.client import LEVELS
        return f"run_level 就绪, 级别 {list(LEVELS)}"

    ok &= _check("导入扫描流水线", check_cli)

    def check_brute():
        from sqlitool.brute import (
            DEFAULT_PASSWORDS,
            DEFAULT_TARGET,
            DEFAULT_USERNAMES,
            build_wordlist,
        )
        combos = build_wordlist()
        first_user, first_pass = combos[0]
        return (
            f"引擎就绪, 内置 {len(DEFAULT_USERNAMES)}x{len(DEFAULT_PASSWORDS)}"
            f" = {len(combos)} 组, 首试 {first_user}/{first_pass}, 目标 {DEFAULT_TARGET}"
        )

    ok &= _check("导入暴力破解引擎", check_brute)

    def check_rce():
        from sqlitool.rce import DEFAULT_TARGET, PRESETS, SEPARATORS
        labels = "/".join(label for _, label in SEPARATORS)
        return (
            f"引擎就绪, 分隔符候选 {labels}, 预设 {len(PRESETS)} 个, 目标 {DEFAULT_TARGET}"
        )

    ok &= _check("导入命令执行引擎", check_rce)

    def check_xss():
        from sqlitool.xss import (
            DEFAULT_TARGET,
            HANDLER_CANDIDATES,
            HANDLER_TEMPLATES,
            PARAM,
            TAG_CANDIDATES,
            poc_url,
        )
        sample = poc_url(
            DEFAULT_TARGET, HANDLER_TEMPLATES[0][2].format(expr="alert('haha')")
        )
        return (
            f"引擎就绪, 参数 {PARAM}, 探测 {len(TAG_CANDIDATES)} 标签 x "
            f"{len(HANDLER_CANDIDATES)} 事件, 模板 {len(HANDLER_TEMPLATES)} 条, "
            f"样例 {sample[:52]}..."
        )

    ok &= _check("导入XSS检测引擎", check_xss)

    def check_port():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.5)
            if sock.connect_ex((host, port)) == 0:
                raise RuntimeError(f"{host}:{port} 已被占用，请换 --port")
        finally:
            sock.close()
        # 试绑定
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
        finally:
            srv.close()
        return f"{host}:{port} 可绑定"

    ok &= _check("端口可用性", check_port)

    def check_dvwa():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.8)
            if sock.connect_ex(("127.0.0.1", 80)) != 0:
                raise RuntimeError("127.0.0.1:80 未监听，phpstudy 的 Apache 没启动？")
        finally:
            sock.close()
        return "DVWA 端口 80 在线"

    ok &= _check("DVWA 可达性", check_dvwa)

    print("-" * 64)
    if ok:
        print("  [OK] 全部通过，可以启动：")
        print(f"       python webui.py --port {port} --open")
    else:
        print("  [!!] 有检查未通过，请按上面提示处理后重试")
    print("=" * 64)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webui.py",
        description="SQLi 工具 Web 控制台（赛博朋克界面，仅用于本地授权测试）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1（仅本机）")
    parser.add_argument("--port", type=int, default=0, help="监听端口，默认 8770（被占用会自动顺延）")
    parser.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    parser.add_argument("--selftest", action="store_true", help="只做环境自检，不启动服务")
    parser.add_argument("--version", action="version", version="sqlitool")
    args = parser.parse_args(argv)

    _log(f"start argv={sys.argv[1:]} cwd={os.getcwd()}")

    from sqlitool.webapp import DEFAULT_PORT, log_line, serve

    port = args.port or DEFAULT_PORT
    if args.selftest:
        code = selftest(args.host, port)
        _log(f"selftest exit={code}")
        return code

    log_line(f"launching host={args.host} port={port} open={args.open}")
    code = serve(args.host, port, args.open)
    _log(f"serve exited code={code}")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[*] 已中断")
        _log("keyboard interrupt")
        sys.exit(130)
    except Exception:                                # noqa: BLE001 - 启动失败要看得见
        text = traceback.format_exc()
        _log("FATAL\n" + text)
        print("\n[!] 启动失败，完整错误如下：\n")
        print(text)
        print("\n提示：可以用 --selftest 做环境自检")
        print(f"      本次错误已记录到 {LOG_PATH}")
        sys.exit(1)
