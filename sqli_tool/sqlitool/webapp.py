"""赛博朋克风 Web 控制台后端（纯标准库，无额外依赖）。

设计要点：
  * 复用 ``cli.run_level`` 的完整流水线，不重复实现检测/提取逻辑
  * ``WebConsole`` 把终端输出结构化成事件流，前端按前缀着色
  * 任务跑在后台线程，前端用游标（cursor）增量拉取，避免长连接
  * 默认只绑定 127.0.0.1，本机自用
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import traceback
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from . import __version__
from .brute import DEFAULT_TARGET as BRUTE_TARGET
from .brute import run_brute as brute_run
from .cli import run_level
from .client import LEVELS, AuthError, TargetError
from .console import Console
from .rce import DEFAULT_TARGET as RCE_TARGET
from .rce import run_rce as rce_run
from .xss import DEFAULT_TARGET as XSS_TARGET
from .xss import run_xss as xss_run

BANNER_LINES = (
    "  ___  ___  _    ___   ____ ___ ",
    " / __|/ _ \\| |  |_ _| |___ \\__ \\",
    " \\__ \\ (_) | |__ | |    __) | ) |",
    " |___/\\__\\_\\____|___|  |____/|___/",
)


def _paint_banner(console) -> None:
    for line in BANNER_LINES:
        console.write(line)
    console.write("")

WEB_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web"
)
INDEX_FILE = os.path.join(WEB_DIR, "index.html")
LOG_FILE = os.path.join(os.path.dirname(WEB_DIR), "webui.log")


def log_line(message: str) -> None:
    """把启动/错误信息追加到 webui.log —— 控制台窗口被关掉也能事后排查。"""
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            handle.write(f"[{stamp}] {message}\n")
    except OSError:
        pass

MAX_EVENTS = 6000      # 单个任务最多保留的日志行
MAX_JOBS = 16          # 内存里保留的历史任务数
DEFAULT_PORT = 8770


# --------------------------------------------------------------------------
# 任务
# --------------------------------------------------------------------------
class Job:
    """一次扫描任务：状态 + 增量事件流 + 结构化结果。"""

    def __init__(self, options: dict) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.options = options or {}
        self.status = "running"          # running | done | error
        self.error: str | None = None
        self.result: dict = {"levels": {}}
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.events: list[dict] = []
        self._lock = threading.Lock()

    # -- 事件 ----------------------------------------------------------
    def emit(self, text: str, kind: str = "plain", level: str = "") -> None:
        with self._lock:
            if len(self.events) >= MAX_EVENTS:
                return
            self.events.append(
                {
                    "i": len(self.events),
                    "t": round(time.time() - self.started_at, 2),
                    "kind": kind,
                    "level": level,
                    "text": text,
                }
            )

    def snapshot(self, cursor: int = 0) -> dict:
        with self._lock:
            cursor = max(0, min(cursor, len(self.events)))
            events = self.events[cursor:]
            total = len(self.events)
            status = self.status
            error = self.error
            levels = self.result.get("levels", {})
        return {
            "id": self.id,
            "status": status,
            "cursor": total,
            "events": events,
            "levels": levels,
            "error": error,
            "elapsed": round((self.finished_at or time.time()) - self.started_at, 2),
        }

    def brief(self) -> dict:
        return {
            "id": self.id,
            "status": self.status,
            "level": self.options.get("level", "all"),
            "mode": self.options.get("mode", "sqli"),
            "target": self.options.get("target", ""),
            "started_at": self.started_at,
        }

    # -- 执行 ----------------------------------------------------------
    def run(self) -> None:
        try:
            self._dispatch()
            self.status = "done"
        except Exception:                              # noqa: BLE001 - 兜底
            self.status = "error"
            self.error = traceback.format_exc(limit=4)
            self.emit("扫描异常终止", "err")
            for line in (self.error or "").strip().splitlines()[-6:]:
                self.emit(line, "err")
        finally:
            self.finished_at = time.time()
            self.emit(
                f"// 任务结束 status={self.status} 耗时={round(self.finished_at - self.started_at, 2)}s",
                "plain",
            )

    def _dispatch(self) -> None:
        mode = (self.options.get("mode") or "sqli").lower()
        if mode == "brute":
            self._run_brute()
        elif mode == "exec":
            self._run_exec()
        elif mode == "xss":
            self._run_xss()
        else:
            self._run_levels()

    def _run_xss(self) -> None:
        """反射型 XSS：复用 xss 模块。"""
        options = self.options
        verbose = bool(options.get("verbose"))

        head = WebConsole(self, "", verbose)
        _paint_banner(head)
        head.ok(f"XSS Console v{__version__} 已启动")
        head.kv("target", options.get("target") or XSS_TARGET)
        head.kv("mode", "reflected xss")

        wanted = options.get("level") or "low"
        levels = [lvl for lvl in (list(LEVELS) if wanted == "all" else [wanted]) if lvl in LEVELS]

        for level in levels:
            console = WebConsole(self, level, verbose)
            console.section(f"[{level.upper()}] 反射型 XSS 检测")
            args = _build_xss_args(options, level)
            entry = xss_run(args, console)
            entry["level"] = level
            self.result["levels"][level] = entry
            if entry.get("vulnerable"):
                console.ok(f"[{level.upper()}] 可弹窗，payload {entry.get('payload')}")
            else:
                console.warn(f"[{level.upper()}] 未找到可执行的反射点 ({entry.get('verdict')})")

    def _run_exec(self) -> None:
        """命令执行：复用 rce 模块，结果结构同样塞进 levels 字典。"""
        options = self.options
        verbose = bool(options.get("verbose"))

        head = WebConsole(self, "", verbose)
        _paint_banner(head)
        head.ok(f"RCE Console v{__version__} 已启动")
        head.kv("target", options.get("target") or RCE_TARGET)
        head.kv("mode", "command injection")

        wanted = options.get("level") or "low"
        levels = [lvl for lvl in (list(LEVELS) if wanted == "all" else [wanted]) if lvl in LEVELS]

        for level in levels:
            console = WebConsole(self, level, verbose)
            console.section(f"[{level.upper()}] 命令执行检测")
            args = _build_exec_args(options, level)
            entry = rce_run(args, console)
            entry["level"] = level
            self.result["levels"][level] = entry
            if entry.get("vulnerable"):
                console.ok(f"[{level.upper()}] 可注入，分隔符 {entry.get('separator')}")
            else:
                console.warn(f"[{level.upper()}] 不可注入")

    def _run_brute(self) -> None:
        """暴力破解：复用 brute 模块，结果结构与注入任务保持一致（levels 字典）。"""
        options = self.options
        verbose = bool(options.get("verbose"))

        head = WebConsole(self, "", verbose)
        _paint_banner(head)
        head.ok(f"Brute Console v{__version__} 已启动")
        head.kv("target", options.get("target") or BRUTE_TARGET)
        head.kv("mode", "brute force / dictionary")

        wanted = options.get("level") or "low"
        levels = [lvl for lvl in (list(LEVELS) if wanted == "all" else [wanted]) if lvl in LEVELS]

        for level in levels:
            console = WebConsole(self, level, verbose)
            console.section(f"[{level.upper()}] 字典攻击")
            args = _build_brute_args(options, level)
            try:
                entry = brute_run(args, console)
            except AuthError as exc:
                console.err(f"登录态问题: {exc}")
                entry = {"mode": "brute", "level": level, "vulnerable": False, "hits": [], "error": str(exc)}
            except TargetError as exc:
                console.err(f"请求失败: {exc}")
                entry = {"mode": "brute", "level": level, "vulnerable": False, "hits": [], "error": str(exc)}
            entry["level"] = level
            self.result["levels"][level] = entry
            if entry.get("vulnerable"):
                console.ok(f"[{level.upper()}] 命中 {len(entry.get('hits') or [])} 组凭据")
            else:
                console.warn(f"[{level.upper()}] 字典跑完未命中")

    def _run_levels(self) -> None:
        options = self.options
        levels = list(LEVELS) if options.get("level", "all") == "all" else [options["level"]]
        verbose = bool(options.get("verbose"))

        head = WebConsole(self, "", verbose)
        _paint_banner(head)
        head.ok(f"SQLi Console v{__version__} 已启动")
        head.kv("target", options.get("target", ""))
        head.kv("levels", ", ".join(levels))
        if options.get("no_dump"):
            head.warn("已开启 no_dump：只做检测，不进入利用阶段")

        for level in levels:
            console = WebConsole(self, level, verbose)
            console.section(f"[{level.upper()}] 开始")
            args = _build_args(options, level)
            try:
                entry = run_level(args, level, console)
            except AuthError as exc:
                console.err(f"登录态问题: {exc}")
                entry = {"level": level, "vulnerable": False, "error": str(exc)}
            except TargetError as exc:
                console.err(f"请求失败: {exc}")
                entry = {"level": level, "vulnerable": False, "error": str(exc)}
            entry["level"] = level
            self.result["levels"][level] = entry
            if entry.get("vulnerable"):
                console.ok(f"[{level.upper()}] 结果: 存在注入 ({entry.get('technique')})")
            else:
                console.warn(f"[{level.upper()}] 结果: 未发现注入")


class WebConsole(Console):
    """把控制台输出转成事件流，供前端渲染成霓虹终端。"""

    def __init__(self, job: Job, level: str = "", verbose: bool = False) -> None:
        super().__init__(color=False, verbose=verbose)
        self.job = job
        self.level_name = level

    # 前端自己上色，这里去掉 ANSI
    def paint(self, text: str, *styles: str) -> str:
        return text

    def _emit(self, text: str, kind: str) -> None:
        self.job.emit(text, kind, self.level_name)

    def write(self, message: str = "") -> None:
        self._emit(message, "plain")

    def info(self, message: str) -> None:
        self._emit("[*] " + message, "info")

    def ok(self, message: str) -> None:
        self._emit("[+] " + message, "ok")

    def warn(self, message: str) -> None:
        self._emit("[!] " + message, "warn")

    def err(self, message: str) -> None:
        self._emit("[-] " + message, "err")

    def debug(self, message: str) -> None:
        if self.verbose:
            self._emit("[d] " + message, "debug")


def _build_args(options: dict, level: str) -> SimpleNamespace:
    """把前端提交的选项翻译成 cli.run_level 需要的参数对象。"""
    return SimpleNamespace(
        target=options.get("target") or "",
        cookie=options.get("cookie") or "",
        level=level,
        columns=options.get("columns") or None,
        technique=options.get("technique") or "auto",
        sleep=float(options.get("sleep") or 5),
        read_file=options.get("read_file") or None,
        dump_table=None,
        no_dump=bool(options.get("no_dump")),
        max_rows=int(options.get("max_rows") or 10),
        timeout=float(options.get("timeout") or 15),
        delay=float(options.get("delay") or 0),
        json_path=None,
        auto_login=bool(options.get("auto_login")),
        user=options.get("user") or "admin",
        password=options.get("password") or "password",
        db=options.get("db") or None,
        no_color=True,
        verbose=bool(options.get("verbose")),
    )


def _build_brute_args(options: dict, level: str) -> SimpleNamespace:
    """把前端提交的选项翻译成 brute.run_brute 需要的参数对象。"""
    return SimpleNamespace(
        target=options.get("target") or BRUTE_TARGET,
        cookie=options.get("cookie") or "",
        level=level,
        users=options.get("brute_users") or None,
        passwords=options.get("brute_passwords") or None,
        user_list=None,
        pass_list=None,
        order=options.get("brute_order") or "password",
        max_attempts=int(options.get("brute_max") or 120),
        delay=float(options.get("delay") or 0),
        timeout=float(options.get("timeout") or 15),
        all=bool(options.get("brute_all")),
        shuffle=bool(options.get("brute_shuffle")),
        progress_every=10,
        json_path=None,
        no_color=True,
        verbose=bool(options.get("verbose")),
    )


def _build_xss_args(options: dict, level: str) -> SimpleNamespace:
    """把前端提交的选项翻译成 xss.run_xss 需要的参数对象。

    xss_payload 可以是多行文本，一行一条；空行和 # 开头的行会被忽略。
    """
    raw = str(options.get("xss_payload") or "")
    custom = [
        line.strip()
        for line in raw.replace("\r", "\n").split("\n")
        if line.strip() and not line.strip().startswith("#")
    ]
    return SimpleNamespace(
        target=options.get("target") or XSS_TARGET,
        cookie=options.get("cookie") or "",
        level=level,
        payload=custom or None,
        delay=float(options.get("delay") or 0),
        timeout=float(options.get("timeout") or 20),
        auto_login=bool(options.get("auto_login")),
        user=options.get("user") or "admin",
        password=options.get("password") or "password",
        json_path=None,
        no_color=True,
        verbose=bool(options.get("verbose")),
    )


def _build_exec_args(options: dict, level: str) -> SimpleNamespace:
    """把前端提交的选项翻译成 rce.run_rce 需要的参数对象。

    exec_cmd 可以是多行文本，一行一条命令；空行和 # 开头的行会被忽略。
    """
    raw = str(options.get("exec_cmd") or "")
    commands = [
        line.strip()
        for line in raw.replace("\r", "\n").split("\n")
        if line.strip() and not line.strip().startswith("#")
    ]
    return SimpleNamespace(
        target=options.get("target") or RCE_TARGET,
        cookie=options.get("cookie") or "",
        level=level,
        cmd=commands,
        preset=None,
        interactive=False,
        delay=float(options.get("delay") or 0),
        timeout=float(options.get("timeout") or 25),
        json_path=None,
        no_color=True,
        verbose=bool(options.get("verbose")),
    )


# --------------------------------------------------------------------------
# 任务管理
# --------------------------------------------------------------------------
class JobManager:
    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def start(self, options: dict) -> Job:
        job = Job(options)
        with self._lock:
            self.jobs[job.id] = job
            overflow = len(self.jobs) - MAX_JOBS
            if overflow > 0:
                for stale in sorted(self.jobs.values(), key=lambda j: j.started_at)[:overflow]:
                    self.jobs.pop(stale.id, None)
        threading.Thread(target=job.run, daemon=True, name=f"job-{job.id}").start()
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self.jobs.get(job_id)

    def briefs(self) -> list[dict]:
        with self._lock:
            jobs = sorted(self.jobs.values(), key=lambda j: j.started_at, reverse=True)
        return [job.brief() for job in jobs]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
def make_handler(manager: JobManager):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"SQLiConsole/{__version__}"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:      # 静音访问日志
            return

        # -- 工具方法 --------------------------------------------------
        def _json(self, payload: dict, status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _file(self, path: str, content_type: str) -> None:
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                self._json({"error": "界面文件缺失", "path": path}, 404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")     # 改完界面刷新即生效
            self.end_headers()
            self.wfile.write(data)

        # -- GET ------------------------------------------------------
        def do_GET(self) -> None:                            # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path

            if route in ("/", "/index.html"):
                self._file(INDEX_FILE, "text/html; charset=utf-8")
                return
            if route == "/api/health":
                self._json({"ok": True, "version": __version__})
                return
            if route == "/api/jobs":
                self._json({"jobs": manager.briefs()})
                return
            if route.startswith("/api/job/"):
                job_id = route.rsplit("/", 1)[-1]
                job = manager.get(job_id)
                if job is None:
                    self._json({"error": "任务不存在"}, 404)
                    return
                query = parse_qs(parsed.query)
                try:
                    cursor = int(query.get("cursor", ["0"])[0])
                except (TypeError, ValueError):
                    cursor = 0
                self._json(job.snapshot(cursor))
                return
            self._json({"error": "未找到"}, 404)

        # -- POST -----------------------------------------------------
        def do_POST(self) -> None:                           # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/scan":
                self._json({"error": "未找到"}, 404)
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                options = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                self._json({"error": "请求体不是合法 JSON"}, 400)
                return
            if not isinstance(options, dict):
                self._json({"error": "请求体必须是 JSON 对象"}, 400)
                return
            mode = str(options.get("mode") or "sqli").lower()
            if mode not in ("sqli", "brute", "exec", "xss"):
                self._json({"error": "mode 只能是 sqli / brute / exec / xss"}, 400)
                return
            level = str(options.get("level") or "all")
            if level not in LEVELS and level != "all":
                self._json({"error": f"level 只能是 {list(LEVELS)} 或 all"}, 400)
                return
            job = manager.start(options)
            self._json({"job_id": job.id}, 202)

    return Handler


def _bind(host: str, port: int, handler) -> tuple[ThreadingHTTPServer, int]:
    """绑定端口，被占用时自动顺延，返回 (httpd, 实际端口)。"""
    last_error: OSError | None = None
    for candidate in range(port, port + 12):
        try:
            return ThreadingHTTPServer((host, candidate), handler), candidate
        except OSError as exc:
            last_error = exc
    raise last_error if last_error else OSError(f"无法绑定 {host}:{port}")


def _probe(url: str) -> None:
    """启动后自己访问一次 /api/health，把结果打印出来。

    窗口里看到 [OK] 就说明端口真的在监听；看不到就是启动阶段出了问题。
    手动构造 opener 是为了绕过系统代理（urllib 默认会读 WinINET 设置）。
    """
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url + "api/health", timeout=3) as response:
            body = response.read(200).decode("utf-8", "replace").strip()
        print(f"  [OK] 端口自检通过 -> {body}")
        log_line(f"self probe ok: {body}")
    except Exception as exc:                        # noqa: BLE001 - 自检失败要打印
        print(f"  [!] 端口自检失败: {exc}")
        log_line(f"self probe failed: {exc}")
    try:
        sys.stdout.flush()
    except Exception:                               # noqa: BLE001
        pass


def serve(host: str = "127.0.0.1", port: int = DEFAULT_PORT, open_browser: bool = False) -> int:
    """启动 Web 控制台，阻塞直到 Ctrl+C。"""
    manager = JobManager()
    handler = make_handler(manager)

    try:
        httpd, actual_port = _bind(host, port, handler)
    except OSError as exc:
        message = f"无法监听 {host}:{port} -> {exc}"
        print(f"[!] {message}")
        print("    端口可能被占用或权限不足，试试: python webui.py --port 8780")
        log_line(message)
        return 1

    if actual_port != port:
        print(f"[!] 端口 {port} 已被占用，自动改用 {actual_port}")

    httpd.daemon_threads = True
    url = f"http://{host}:{actual_port}/"
    print("=" * 64)
    print("  SQLi CONSOLE // 赛博朋克 Web 界面")
    print("=" * 64)
    print(f"  地址: {url}")
    print("  " + "-" * 60)
    print("  [*] 看到上面这行地址才算启动成功")
    print("  [*] 下面出现 [OK] 端口自检通过 = 服务真的在监听")
    print("  [*] 保持本窗口开启，Ctrl+C 停止")
    print("=" * 64)
    try:
        sys.stdout.flush()
    except Exception:                                   # noqa: BLE001
        pass

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    log_line(f"serving {url} pid={os.getpid()} python={sys.version.split()[0]}")
    threading.Timer(0.6, lambda: _probe(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 正在关闭 ...")
    except Exception:                                   # noqa: BLE001 - 兜底记录
        log_line("serve_forever 异常:\n" + traceback.format_exc())
        raise
    finally:
        httpd.server_close()
        log_line(f"stopped {url}")
    return 0


__all__ = ["Job", "JobManager", "WebConsole", "log_line", "make_handler", "serve"]
