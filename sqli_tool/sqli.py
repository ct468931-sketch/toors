#!/usr/bin/env python
"""DVWA SQL 注入验证工具 —— 入口脚本。

用法:
    python sqli.py --level all
"""

from __future__ import annotations

import sys

from sqlitool.cli import main

if __name__ == "__main__":
    sys.exit(main())
