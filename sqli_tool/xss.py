#!/usr/bin/env python
"""DVWA 反射型 XSS 检测工具 —— 与 SQL 注入 / 暴力破解 / 命令执行共用同一套环境。

判定标准：能弹出 alert('haha') 且不造成其它影响。

用法:
    python xss.py                              # low 级别，跑内置 payload
    python xss.py -l all
    python xss.py -p "<svg onload=alert('haha')>"
"""

from __future__ import annotations

import argparse
import json
import sys

from sqlitool import __version__
from sqlitool.client import DEFAULT_COOKIE, LEVELS, AuthError, TargetError
from sqlitool.console import Console
from sqlitool.xss import DEFAULT_TARGET, PARAM, PAYLOADS, run_levels


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xss.py",
        description="DVWA 反射型 XSS 检测工具 —— 仅用于本地授权实验环境",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-t", "--target", default=DEFAULT_TARGET, help="目标地址")
    parser.add_argument("-c", "--cookie", default=DEFAULT_COOKIE, help="会话 cookie")
    parser.add_argument(
        "-l", "--level", default="low", choices=[*LEVELS, "all"], help="安全级别"
    )
    parser.add_argument(
        "-p", "--payload", action="append", default=None,
        help="自定义 payload（可重复）；不给则由过滤规则自动生成",
    )
    parser.add_argument("--delay", type=float, default=0.0, help="每次请求前延迟（秒）")
    parser.add_argument("--timeout", type=float, default=20.0, help="单次请求超时（秒）")
    parser.add_argument(
        "--auto-login", action="store_true",
        help="cookie 失效时用用户名密码自动登录（推荐，免去手工取 PHPSESSID）",
    )
    parser.add_argument("--user", default="admin", help="自动登录用户名")
    parser.add_argument("--password", default="password", help="自动登录密码")
    parser.add_argument("--list-payloads", action="store_true", help="列出内置 payload")
    parser.add_argument(
        "--fingerprint", action="store_true",
        help="只分析目标的过滤规则并输出规则画像，不试射 payload",
    )
    parser.add_argument("--json", dest="json_path", default=None, help="把结果写入 JSON")
    parser.add_argument("--no-color", action="store_true", help="关闭彩色输出")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出反射上下文")
    parser.add_argument("--version", action="version", version=f"sqli_tool xss {__version__}")
    return parser


def _print_payloads(console: Console) -> None:
    console.info(f"内置 payload（参数 {PARAM}）：")
    for item in PAYLOADS:
        console.write(f"  {item['id']:<12} {item['payload']}")
        console.write(f"  {'':<12} {item['note']}")
    console.write()


def _print_summary(report: dict, console: Console) -> None:
    console.section("汇总")
    console.write(f"  {'级别':<8}{'可弹窗':<8}{'结论':<12}{'请求':<6}耗时")
    for level, entry in report.get("levels", {}).items():
        ok = "是" if entry.get("vulnerable") else "否"
        console.write(
            f"  {level:<8}{ok:<8}{entry.get('verdict') or '-':<12}"
            f"{entry.get('requests', 0):<6}{entry.get('elapsed', 0)}s"
        )
        if entry.get("error"):
            console.write(f"          -> {entry['error']}")

    urls = [
        (level, entry.get("poc_url"))
        for level, entry in report.get("levels", {}).items()
        if entry.get("poc_url")
    ]
    if urls:
        console.section("可直接打开验证的 URL")
        for level, url in urls:
            console.write(f"  [{level}] {url}")
        console.warn("浏览器里 DVWA 的 security 需与对应级别一致，否则弹不出来")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(color=False if args.no_color else None, verbose=args.verbose)

    console.write(console.paint("  REFLECTED XSS  //  DVWA 反射型跨站", "bold", "magenta"))
    console.write(console.paint(f"  v{__version__}  |  仅用于本地授权测试环境 (DVWA)", "grey"))
    console.write()

    if args.list_payloads:
        _print_payloads(console)
        return 0

    report: dict = {"tool": "sqli_tool.xss", "version": __version__, "levels": {}}
    code = 0
    try:
        report["levels"] = run_levels(args, console)
    except AuthError as exc:
        console.err(f"登录态问题: {exc}")
        console.info("处理办法：浏览器重新登录 DVWA 后复制新的 PHPSESSID，用 -c 传入")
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
