"""终端输出与配色。"""

from __future__ import annotations

import os
import sys

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "underline": "\033[4m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
    "grey": "\033[90m",
}


def enable_windows_ansi() -> bool:
    """尝试为 Windows 控制台打开 VT100 转义支持。"""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


class Console:
    """极简的控制台封装，兼容不支持颜色的环境。"""

    def __init__(self, color: bool | None = None, verbose: bool = False) -> None:
        self.verbose = verbose
        if color is None:
            color = self._default_color()
        self.color = color

    @staticmethod
    def _default_color() -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        if not sys.stdout.isatty():
            return False
        if os.name == "nt":
            return enable_windows_ansi()
        return True

    def paint(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        prefix = "".join(_ANSI.get(style, "") for style in styles)
        return f"{prefix}{text}{_ANSI['reset']}"

    def write(self, message: str = "") -> None:
        sys.stdout.write(message + "\n")
        sys.stdout.flush()

    def info(self, message: str) -> None:
        self.write(self.paint("[*] ", "cyan") + message)

    def ok(self, message: str) -> None:
        self.write(self.paint("[+] ", "green") + message)

    def warn(self, message: str) -> None:
        self.write(self.paint("[!] ", "yellow") + message)

    def err(self, message: str) -> None:
        self.write(self.paint("[-] ", "red") + message)

    def debug(self, message: str) -> None:
        if self.verbose:
            self.write(self.paint("[d] ", "grey") + message)

    def kv(self, key: str, value: str, indent: int = 4) -> None:
        pad = " " * indent
        self.write(f"{pad}{self.paint(key + ':', 'dim')} {value}")

    def section(self, title: str) -> None:
        bar = "=" * 62
        self.write()
        self.write(self.paint(bar, "grey"))
        self.write(self.paint("  " + title, "bold", "magenta"))
        self.write(self.paint(bar, "grey"))

    def banner(self, version: str) -> None:
        lines = [
            r"   _____ ____  _     ___   ",
            r"  / ____/ __ \| |   |_ _|  ",
            r"  \___ \ |  | | |    | |   ",
            r"  ____) | |__| | |___ | |   注入验证工具",
            r" /_____/\___\_\_____|___|   ",
        ]
        for line in lines:
            self.write(self.paint(line, "cyan"))
        self.write(self.paint(f"  v{version}  |  仅用于本地授权测试环境 (DVWA)", "grey"))
