#!/usr/bin/env python
"""DVWA 命令执行（命令注入）工具 —— 与 SQL 注入 / 暴力破解共用同一套环境。

用法:
    python rce.py                                  # 检测 + 指纹
    python rce.py --cmd "whoami" --cmd "dir"
    python rce.py --preset ip --preset users
    python rce.py --level high --cmd "type C:\\Windows\\win.ini"
    python rce.py --interactive                    # 交互式执行
"""

from __future__ import annotations

import argparse
import json
import sys

from sqlitool import __version__
from sqlitool.client import DEFAULT_COOKIE, LEVELS, AuthError, TargetError
from sqlitool.console import Console
from sqlitool.rce import (
    DEFAULT_TARGET,
    PRESETS,
    RceEngine,
    interactive,
    run_levels,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rce.py",
        description="DVWA 命令执行漏洞利用工具 —— 仅用于本地授权实验环境",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-t", "--target", default=DEFAULT_TARGET, help="目标地址")
    parser.add_argument("-c", "--cookie", default=DEFAULT_COOKIE, help="会话 cookie")
    parser.add_argument(
        "-l", "--level", default="low", choices=[*LEVELS, "all"], help="安全级别"
    )
    parser.add_argument(
        "-x", "--cmd", action="append", default=None, help="要执行的命令，可重复多次"
    )
    parser.add_argument(
        "--preset",
        action="append",
        default=None,
        choices=sorted(PRESETS),
        help="常用命令预设，可重复多次",
    )
    parser.add_argument(
        "--list-presets", action="store_true", help="列出所有命令预设后退出"
    )
    parser.add_argument(
        "-i", "--interactive", action="store_true", help="交互式执行（像本地 shell 一样）"
    )
    parser.add_argument("--delay", type=float, default=0.0, help="每次请求前延迟（秒）")
    parser.add_argument("--timeout", type=float, default=25.0, help="单次请求超时（秒）")
    parser.add_argument("--json", dest="json_path", default=None, help="把结果写入 JSON")
    parser.add_argument("--no-color", action="store_true", help="关闭彩色输出")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出调试信息")
    parser.add_argument("--version", action="version", version=f"sqli_tool rce {__version__}")
    return parser


def _print_presets(console: Console) -> None:
    console.info("可用命令预设：")
    for name, command in PRESETS.items():
        console.kv(name, command)


def _print_summary(report: dict, console: Console) -> None:
    console.section("汇总")
    console.write(f"  {'级别':<8}{'可注入':<8}{'分隔符':<12}{'请求':<6}耗时")
    for level, entry in report.get("levels", {}).items():
        ok = "是" if entry.get("vulnerable") else "否"
        console.write(
            f"  {level:<8}{ok:<8}{str(entry.get('separator') or '-'):<12}"
            f"{entry.get('requests', 0):<6}{entry.get('elapsed', 0)}s"
        )
        if entry.get("error"):
            console.write(f"          -> {entry['error']}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(color=False if args.no_color else None, verbose=args.verbose)

    console.write(console.paint("  COMMAND EXEC  //  DVWA 命令注入", "bold", "magenta"))
    console.write(console.paint(f"  v{__version__}  |  仅用于本地授权测试环境 (DVWA)", "grey"))
    console.write()

    if args.list_presets:
        _print_presets(console)
        return 0

    if args.interactive:
        if args.level == "all":
            console.err("交互模式需要指定单一级别（low / medium / high）")
            return 2
        console.kv("目标", args.target)
        console.kv("级别", args.level)
        console.kv("cookie", "已加载" if args.cookie else "默认")
        engine = RceEngine(
            target=args.target,
            cookie=args.cookie,
            level=args.level,
            timeout=args.timeout,
            delay=args.delay,
            console=console,
        )
        try:
            if not engine.detect():
                console.err("未找到可用的命令分隔符，无法进入交互模式")
                return 1
            console.section("指纹")
            info = engine.fingerprint()
            console.kv("系统", info.get("os", "?"))
            console.kv("版本", info.get("ver") or "-")
            console.kv("用户", info.get("user") or "-")
            console.kv("主机", info.get("host") or "-")
            console.kv("目录", info.get("cwd") or "-")
            interactive(engine, console)
        except AuthError as exc:
            console.err(f"登录态问题: {exc}")
            console.info("处理办法：浏览器重新登录 DVWA 后复制新的 PHPSESSID，用 -c 传入")
            return 2
        except TargetError as exc:
            console.err(f"请求失败: {exc}")
            return 3
        except KeyboardInterrupt:
            console.warn("已中断")
        return 0

    report: dict = {"tool": "sqli_tool.rce", "version": __version__, "levels": {}}
    code = 0
    try:
        report["levels"] = run_levels(args, console)
    except AuthError as exc:
        console.err(f"登录态问题: {exc}")
        code = 2
    except TargetError as exc:
        console.err(f"请求失败: {exc}")
        console.info("处理办法：确认 phpstudy 的 Apache 已启动，且目标地址可访问")
        code = 3

    _print_summary(report, console)

    vulnerable = any((e or {}).get("vulnerable") for e in report["levels"].values())
    report["vulnerable"] = vulnerable

    if args.json_path:
        try:
            with open(args.json_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, ensure_ascii=False, indent=2)
            console.info(f"报告已写入 {args.json_path}")
        except OSError as exc:
            console.err(f"写入报告失败: {exc}")
            code = code or 4

    if code:
        return code
    return 0 if vulnerable else 1


if __name__ == "__main__":
    sys.exit(main())
