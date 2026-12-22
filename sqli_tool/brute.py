#!/usr/bin/env python
"""DVWA 暴力破解工具（与 SQL 注入工具共用同一套环境与 cookie）。

用法:
    python brute.py                      # low 级别 + 内置常见字典
    python brute.py --level high -v
    python brute.py --users admin,root --passwords 123456,password
    python brute.py --user-list users.txt --pass-list pass.txt
    python brute.py --level all --json brute.json
"""

from __future__ import annotations

import argparse
import json
import sys

from sqlitool import __version__
from sqlitool.brute import (
    DEFAULT_PASSWORDS,
    DEFAULT_TARGET,
    DEFAULT_USERNAMES,
    build_wordlist,
    estimate_seconds,
    load_lines,
    report_hits,
    run_levels,
    split_list,
)
from sqlitool.client import DEFAULT_COOKIE, LEVELS, AuthError, TargetError
from sqlitool.console import Console


# --------------------------------------------------------------------------
# 参数
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="brute.py",
        description="DVWA 暴力破解（口令字典攻击）——仅用于本地授权实验环境",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-t", "--target", default=DEFAULT_TARGET, help="目标地址")
    parser.add_argument("-c", "--cookie", default=DEFAULT_COOKIE, help="会话 cookie")
    parser.add_argument(
        "-l", "--level", default="low", choices=[*LEVELS, "all"], help="安全级别"
    )

    parser.add_argument("--users", default=None, help="用户名列表，逗号/空格分隔")
    parser.add_argument("--passwords", default=None, help="密码列表，逗号/空格分隔")
    parser.add_argument("--user-list", default=None, help="用户名文件（一行一个）")
    parser.add_argument("--pass-list", default=None, help="密码文件（一行一个）")
    parser.add_argument(
        "--order",
        default="password",
        choices=["password", "user"],
        help="字典展开顺序：password=先遍历密码（弱口令命中更快），user=先遍历用户",
    )
    parser.add_argument(
        "--max-attempts", type=int, default=400, help="最多尝试的组合数"
    )
    parser.add_argument("--delay", type=float, default=0.0, help="每次请求前延迟（秒）")
    parser.add_argument("--timeout", type=float, default=15.0, help="单次请求超时（秒）")
    parser.add_argument("--all", action="store_true", help="命中后不停止，跑完整份字典")
    parser.add_argument("--shuffle", action="store_true", help="打乱字典顺序")
    parser.add_argument("--progress-every", type=int, default=10, help="每 N 次输出一次进度")
    parser.add_argument("--json", dest="json_path", default=None, help="把结果写入 JSON 文件")
    parser.add_argument("--no-color", action="store_true", help="关闭彩色输出")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出调试信息")
    parser.add_argument(
        "--show-wordlist",
        action="store_true",
        help="只打印内置字典预览后退出",
    )
    parser.add_argument("--version", action="version", version=f"sqli_tool brute {__version__}")
    return parser


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------
def _print_wordlist(console: Console) -> None:
    console.info(f"内置用户名（{len(DEFAULT_USERNAMES)}）: {', '.join(DEFAULT_USERNAMES)}")
    console.info(f"内置密码（{len(DEFAULT_PASSWORDS)}）: {', '.join(DEFAULT_PASSWORDS)}")
    combos = build_wordlist()
    console.kv("组合总数", f"{len(combos)}（受 --max-attempts 限制）")
    console.kv("前 8 组", str(combos[:8]))


def _print_summary(report: dict, console: Console) -> None:
    console.section("汇总")
    console.write(f"  {'级别':<8}{'命中':<6}{'尝试':<8}{'请求':<8}耗时")
    levels = report.get("levels", {})
    for level, entry in levels.items():
        if entry.get("error"):
            console.write(f"  {level:<8}{'出错':<6}{'-':<8}{'-':<8}-")
            console.write(f"          -> {entry['error']}")
            continue
        hits = entry.get("hits") or []
        console.write(
            f"  {level:<8}{len(hits):<6}{entry.get('tried', 0):<8}"
            f"{entry.get('requests', 0):<8}{entry.get('elapsed', 0)}s"
        )

    hits_all = [hit for entry in levels.values() for hit in (entry.get("hits") or [])]
    if hits_all:
        console.section("命中凭据（原样输出）")
        report_hits(console, hits_all)


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(color=False if args.no_color else None, verbose=args.verbose)

    console.write(console.paint("  BRUTE FORCE  //  DVWA 字典攻击", "bold", "magenta"))
    console.write(console.paint(f"  v{__version__}  |  仅用于本地授权测试环境 (DVWA)", "grey"))
    console.write()
    console.kv("目标", args.target)
    console.kv("级别", args.level)

    if args.show_wordlist:
        _print_wordlist(console)
        return 0

    # 本地预检：字典规模与预估耗时
    try:
        users = load_lines(args.user_list) if args.user_list else split_list(args.users)
        passwords = load_lines(args.pass_list) if args.pass_list else split_list(args.passwords)
    except OSError as exc:
        console.err(f"读取字典失败: {exc}")
        return 2
    combos = build_wordlist(
        users=users or None,
        passwords=passwords or None,
        order=args.order,
        limit=args.max_attempts,
        shuffle=args.shuffle,
    )
    console.kv("待尝试", f"{len(combos)} 组")
    levels = list(LEVELS) if args.level == "all" else [args.level]
    console.kv(
        "预估耗时",
        f"≈ {estimate_seconds(levels[0], len(combos), args.delay)}s/级别"
        + ("（medium/high 含服务端 sleep）" if set(levels) & {"medium", "high"} else ""),
    )

    report = {"tool": "sqli_tool.brute", "version": __version__, "target": args.target, "levels": {}}
    exit_code = 0
    try:
        report["levels"] = run_levels(args, console)
    except AuthError as exc:
        console.err(f"登录态问题: {exc}")
        console.info("处理办法：浏览器重新登录 DVWA 后复制新的 PHPSESSID，用 -c 传入")
        exit_code = 2
    except TargetError as exc:
        console.err(f"请求失败: {exc}")
        console.info("处理办法：确认 phpstudy 的 Apache/MySQL 已启动，且目标地址可访问")
        exit_code = 3
    except KeyboardInterrupt:
        console.warn("已中断")
        exit_code = 130

    _print_summary(report, console)

    hit_any = any((entry or {}).get("vulnerable") for entry in report["levels"].values())
    report["vulnerable"] = hit_any

    if args.json_path:
        try:
            with open(args.json_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, ensure_ascii=False, indent=2)
            console.info(f"报告已写入 {args.json_path}")
        except OSError as exc:
            console.err(f"写入报告失败: {exc}")
            exit_code = exit_code or 4

    return exit_code if exit_code else (0 if hit_any else 1)


if __name__ == "__main__":
    sys.exit(main())
