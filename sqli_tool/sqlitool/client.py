"""与 DVWA 目标交互的 HTTP 客户端。

负责：
  * 维护登录会话（PHPSESSID）
  * 通过 `security` cookie 切换低/中/高安全级别（本版 DVWA 用 cookie 判断级别）
  * 按级别自动选择 GET / POST / 会话写入的提交方式
  * 解析页面回显（结果行 / 数据库报错）
"""

from __future__ import annotations

import html as html_lib
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_TARGET = "http://127.0.0.1/vulnerabilities/sqli/"
DEFAULT_COOKIE = "PHPSESSID=m2rf5dqfh939jj93nts9a96fi0"
LEVELS = ("low", "medium", "high")

PRE_RE = re.compile(r"<pre>(.*?)</pre>", re.I | re.S)
BR_RE = re.compile(r"<br\s*/?>", re.I)
TAG_RE = re.compile(r"<[^>]+>")
LABEL_RE = re.compile(r"^[^:：]{1,24}[:：]\s*")
TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", re.I)

#: 出现这些片段说明数据库把报错回显到了页面
ERROR_MARKERS = (
    "you have an error in your sql syntax",
    "sql syntax",
    "unclosed quotation mark",
    "unknown column",
    "warning: mysqli",
    "mysqli_sql_exception",
    "something went wrong",
    "check that you are using the correct syntax",
)

#: PHP 致命错误 / 未捕获异常：PHP 8 的 mysqli 默认抛异常，
#: 这类输出不在 <pre> 里，必须全文扫描，否则会被误判成"查询成功但无数据"
FATAL_MARKERS = (
    "fatal error",
    "uncaught mysqli_sql_exception",
    "uncaught mysqli",
    "uncaught error",
    "sqlstate[",
)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0 Safari/537.36 sqlitool/1.0"
)


class TargetError(RuntimeError):
    """与目标通信失败。"""


class AuthError(TargetError):
    """会话无效 / 登录失败。"""


@dataclass
class Result:
    """一次注入请求的解析结果。"""

    rows: list[tuple[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    text: str = ""
    request: str = ""
    #: 本次注入请求的纯耗时（不含限速等待），时间盲注判定用
    elapsed: float = 0.0

    @property
    def empty(self) -> bool:
        return not self.rows and not self.errors


# --------------------------------------------------------------------------
# 解析
# --------------------------------------------------------------------------
def _clean(fragment: str) -> str:
    text = TAG_RE.sub("", fragment)
    return html_lib.unescape(text).strip()


def _strip_label(value: str) -> str:
    match = LABEL_RE.match(value)
    return value[match.end():].strip() if match else value


def _plain_text(body: str, limit: int = 320) -> str:
    text = TAG_RE.sub(" ", body or "")
    text = html_lib.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def parse_result(body: str) -> tuple[list[tuple[str, str]], list[str]]:
    """从页面中提取 (rows, errors)。

    页面回显格式（low/medium/high 相同）::

        <pre>ID: {$id}<br />名字: {$first}<br />姓氏: {$last}</pre>

    报错时 low/medium 回显单个 ``<pre>`` 块，high 只回显 ``Something went wrong.``；
    PHP 8 的 mysqli 会抛未捕获异常，此时页面里是 ``Fatal error: ...``（不在 <pre> 内），
    所以最后还要做一次全文扫描。
    """
    rows: list[tuple[str, str]] = []
    errors: list[str] = []
    for block in PRE_RE.findall(body or ""):
        lowered = block.lower()
        if not BR_RE.search(block) and any(marker in lowered for marker in ERROR_MARKERS):
            errors.append(_clean(block) or block.strip())
            continue
        parts = BR_RE.split(block)
        if len(parts) >= 3:
            rows.append((_strip_label(_clean(parts[1])), _strip_label(_clean(parts[2]))))

    if not errors and not rows:
        lowered_body = (body or "").lower()
        for marker in FATAL_MARKERS:
            index = lowered_body.find(marker)
            if index >= 0:
                start = max(0, index - 60)
                snippet = _plain_text((body or "")[start: start + 480])
                errors.append(f"[PHP致命错误] {snippet or marker}")
                break
        if not errors and len((body or "").strip()) < 32:
            errors.append(
                "[空响应] 页面为空，疑似 PHP 致命错误被 display_errors=Off 静默吞掉"
            )
    return rows, errors


def parse_cookie_string(raw: str | None) -> dict[str, str]:
    """解析 ``a=b; c=d`` 形式的 cookie，并把常见别名归一到 PHPSESSID。"""
    if not raw:
        return dict(parse_cookie_string(DEFAULT_COOKIE))
    cookies: dict[str, str] = {}
    for chunk in re.split(r"[;\n]", raw):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        name, _, value = chunk.partition("=")
        name = name.strip()
        value = value.strip().strip('"')
        if not name:
            continue
        if name.lower() in ("php", "php_sessid", "phpsessid", "session", "sessid"):
            name = "PHPSESSID"
        cookies[name] = value
    return cookies


# --------------------------------------------------------------------------
# 目标
# --------------------------------------------------------------------------
class Target:
    """按安全级别自动适配的 DVWA 注入目标。"""

    def __init__(
        self,
        base_url: str = DEFAULT_TARGET,
        cookie: str = DEFAULT_COOKIE,
        level: str = "low",
        timeout: float = 15.0,
        delay: float = 0.0,
        user_agent: str = DEFAULT_UA,
        console=None,
    ) -> None:
        if level not in LEVELS:
            raise ValueError(f"安全级别必须是 {LEVELS} 之一，收到 {level!r}")
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.level = level
        self.timeout = timeout
        self.delay = delay
        self.console = console
        self.cookies = parse_cookie_string(cookie)
        self.cookies["security"] = level

        self.session = requests.Session()
        self.session.trust_env = False   # 不走系统代理，回环直连
        self.session.headers.update(
            {
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                "Connection": "keep-alive",
            }
        )
        self._host = urlparse(self.base_url).hostname or "127.0.0.1"
        self._apply_cookies()
        self.request_count = 0
        self._last_sent = 0.0
        self._elapsed_accum = 0.0

    # -- cookie / 级别 ------------------------------------------------
    def _apply_cookies(self) -> None:
        """把 cookie 写进 session 的 cookiejar（jar 才是最终生效的那个）。"""
        self.session.cookies.clear()
        for name, value in self.cookies.items():
            self.session.cookies.set(name, value, domain=self._host, path="/")

    def set_level(self, level: str) -> None:
        if level not in LEVELS:
            raise ValueError(f"安全级别必须是 {LEVELS} 之一，收到 {level!r}")
        self.level = level
        self.cookies["security"] = level
        self._apply_cookies()

    # -- 底层请求 ------------------------------------------------------
    def _throttle(self) -> None:
        if self.delay > 0:
            wait = self.delay - (time.monotonic() - self._last_sent)
            if wait > 0:
                time.sleep(wait)
        self._last_sent = time.monotonic()

    def _request(self, method: str, url: str, **kwargs) -> requests.Response:
        self._throttle()
        started = time.perf_counter()
        try:
            resp = self.session.request(
                method, url, timeout=self.timeout, allow_redirects=False, **kwargs
            )
        except requests.RequestException as exc:
            raise TargetError(f"请求 {url} 失败: {exc}") from exc
        finally:
            self._elapsed_accum += time.perf_counter() - started
        self.request_count += 1

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location", "")
            if "login.php" in location:
                raise AuthError("会话已失效，目标跳转回 login.php，请更新 cookie")
            follow_url = urljoin(url, location)
            self._throttle()
            follow_started = time.perf_counter()
            resp = self.session.request(
                "GET", follow_url, timeout=self.timeout, allow_redirects=True
            )
            self._elapsed_accum += time.perf_counter() - follow_started
            self.request_count += 1

        self._sync_session_id()
        return resp

    def _sync_session_id(self) -> None:
        served = self.session.cookies.get("PHPSESSID")
        if served and served != self.cookies.get("PHPSESSID"):
            self.cookies["PHPSESSID"] = served

    # -- 会话检查 / 登录 ----------------------------------------------
    def check_session(self) -> None:
        body = self._request("GET", self.base_url).text
        if "vulnerable_code_area" not in body:
            raise AuthError(
                "未获取到 DVWA 注入页面，会话可能无效（请确认已登录且 cookie 正确）"
            )

    def login(self, username: str, password: str) -> None:
        login_url = urljoin(self.base_url, "../../login.php")
        page = self._request("GET", login_url)
        match = TOKEN_RE.search(page.text)
        if not match:
            raise AuthError("登录页未找到 user_token（可能页面结构不同）")
        data = {
            "username": username,
            "password": password,
            "Login": "Login",
            "user_token": match.group(1),
        }
        self._throttle()
        resp = self.session.post(
            login_url, data=data, timeout=self.timeout, allow_redirects=False
        )
        self.request_count += 1
        self._sync_session_id()
        location = resp.headers.get("Location", "")
        if resp.status_code not in (301, 302) or "index.php" not in location:
            raise AuthError("自动登录失败（用户名/密码错误，或数据库未初始化）")

    # -- 注入请求 ------------------------------------------------------
    def send(self, payload: str) -> Result:
        """按当前级别提交 payload 并解析回显。"""
        self._elapsed_accum = 0.0
        if self.level == "low":
            desc = f"GET  ?id={payload}"
            resp = self._request(
                "GET", self.base_url, params={"id": payload, "Submit": "Submit"}
            )
        elif self.level == "medium":
            desc = f"POST id={payload}"
            resp = self._request(
                "POST", self.base_url, data={"id": payload, "Submit": "Submit"}
            )
        else:
            desc = f"SESSION id={payload}"
            self._request(
                "POST",
                urljoin(self.base_url, "session-input.php"),
                data={"id": payload, "Submit": "Submit"},
            )
            resp = self._request("GET", self.base_url)
        rows, errors = parse_result(resp.text)
        return Result(
            rows=rows,
            errors=errors,
            text=resp.text,
            request=desc,
            elapsed=self._elapsed_accum,
        )

    def result(self, payload: str) -> Result:
        return self.send(payload)


__all__ = [
    "AuthError",
    "DEFAULT_COOKIE",
    "DEFAULT_TARGET",
    "LEVELS",
    "Result",
    "Target",
    "TargetError",
    "parse_cookie_string",
    "parse_result",
]
