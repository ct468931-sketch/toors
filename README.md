[README.md](https://github.com/user-attachments/files/36691820/README.md)
# 🛡️ DVWA 安全测试工具集

![Python](https://img.shields.io/badge/Python-3.13-blue?logo=python&logoColor=white)
![Dependency](https://img.shields.io/badge/dependency-requests-00b4d8)
![Target](https://img.shields.io/badge/target-DVWA-00ff9c)
![Scope](https://img.shields.io/badge/scope-local%20authorized%20lab-ff2d95)
![Web UI](https://img.shields.io/badge/Web%20UI-stdlib%20http.server-aa78ff)

> 针对本地 **DVWA**（Damn Vulnerable Web Application）的 Python 安全测试工具集。
> 默认目标 `http://127.0.0.1/`，可切换 **low / medium / high** 三个难度，
> 自动完成「检测 → 确认 → 利用」全流程。

- ⚠️ **仅限本人授权的本地实验环境（DVWA / phpstudy）**，请勿用于任何未授权目标。
- 同时提供 **命令行** 与 **赛博朋克风 Web 图形控制台** 两种形态。
- 唯一第三方依赖：`requests`（Web 控制台仅用 Python 标准库）。

---

## ✨ 功能特性

| 模块 | 说明 |
| --- | --- |
| 🔍 SQL 注入 | 报错 / UNION / 布尔 / 时间 **四重检测**，库表列全量枚举与逐行导出 |
| 🔐 暴力破解 | 内置字典 + **CSRF token 自动处理**，命中凭据逐字段精确输出 |
| 💻 命令执行 | 分隔符**自动探测**（`&` → `|` → `&&` → `;`）+ 系统指纹 |
| ⚡ 反射型 XSS | **过滤规则画像 → 自动生成绕过 payload**，输出可直接验证的 PoC URL |
| 🐚 WebShell | 上传 / RCE / OUTFILE 三条投递路径，随机口令 · 单命令 · 可自毁 |
| 🖥️ Web 控制台 | 霓虹终端风格，四模式切换，实时事件流，零外部依赖 |

---

## 🏗️ 整体架构

```mermaid
flowchart TB
    subgraph L1["① 命令行入口"]
        A1["sqli.py · SQL 注入"]
        A2["brute.py · 暴力破解"]
        A3["rce.py · 命令执行"]
        A4["xss.py · 反射 XSS"]
        A5["webshell.py · WebShell"]
        A6["webui.py · Web 控制台"]
    end

    subgraph L2["② 核心引擎 sqlitool/"]
        B1["client / payloads / detect / extract"]
        B2["brute / rce / xss / webshell"]
        B3["webapp / console / cli"]
    end

    subgraph L3["③ 目标"]
        C1["本地 DVWA<br/>http://127.0.0.1/"]
        C2["Web 控制台<br/>http://127.0.0.1:8770/"]
    end

    L1 --> L2 --> L3
```

三层结构：最上层是六个命令行入口，中间是共享的核心引擎 `sqlitool/`，
最下层是目标 DVWA 与本地 Web 控制台。所有模块共用同一套 HTTP 会话、cookie 解析与彩色输出风格。

---

## 🎯 五大攻击面

| 模块 | 目标路径 | 核心能力 | 难度 |
| --- | --- | --- | --- |
| SQL 注入 | `/vulnerabilities/sqli/` | 报错 / UNION / 布尔 / 时间 四重检测 | low · medium · high |
| 暴力破解 | `/vulnerabilities/brute/` | 内置字典 + CSRF token 自动处理 | low · medium · high |
| 命令执行 | `/vulnerabilities/exec/` | 分隔符自动探测 + 系统指纹 | low · medium · high |
| 反射型 XSS | `/vulnerabilities/xss_r/` | 过滤规则画像 + 自动绕过生成 | low · medium · high |
| WebShell | 上传 / RCE / OUTFILE | 随机口令 · 单命令 · 可自毁 | low · medium |

---

## 🔍 SQL 注入 · 四阶段流程

```mermaid
flowchart LR
    A["① 注入检测<br/>报错 / UNION / 布尔 / 时间"] --> B["② 数据库指纹与权限<br/>库名 / 版本 / 用户 / 授权"]
    B --> C["③ 表与字段枚举<br/>information_schema"]
    C --> D["④ 数据导出<br/>CONCAT_WS 逐行取数"]
    D -.-> E["附加：LOAD_FILE 读文件<br/>--read-file"]
```

检测命中才进入下一阶段；未命中时该级别直接标记为**安全**。

### 四重检测技术

```mermaid
flowchart LR
    A["基线<br/>id=1 确认回显"] --> B["报错探针<br/>语法错误回显"]
    B --> C["UNION 联合<br/>DSH1/DSH2 标记"]
    C -->|不可用| D["布尔盲注<br/>AND 1=1 / 1=2"]
    D -->|不可用| E["时间盲注<br/>SLEEP 判定"]
```

自动模式优先级：**UNION → 布尔 → 时间**（报错仅作辅助确认与列数线索）。

---

## 🚀 快速开始

```powershell
cd C:\phpstudy_pro\sqli_tool

# 1) 创建虚拟环境并安装依赖（requests）
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1

# 2) 一键测试 low / medium / high
.\run.bat --level all
```

其余模块一键运行：

```powershell
.\run_brute.bat      # 暴力破解
.\run_rce.bat        # 命令执行
.\run_xss.bat        # 反射型 XSS
.\run_webshell.bat   # WebShell 投递 / 运行
```

启动赛博朋克风 Web 控制台（自动打开浏览器）：

```powershell
.\run_web.bat
# 或手动：.\.venv\Scripts\python.exe webui.py --open   → http://127.0.0.1:8770/
```

---

## 📁 目录结构

```
sqli_tool/
├─ sqli.py / brute.py / rce.py / xss.py   # 各模块命令行入口
├─ webshell.py                            # WebShell 投递 / 运行
├─ webui.py                               # Web 控制台入口
├─ poc_whoami.py / poc_xss_alert.py       # 独立 PoC（仅标准库）
├─ run*.bat / start_web.bat / stop_web.bat
├─ bootstrap.ps1                          # 建虚拟环境 + 装依赖
├─ requirements.txt                       # requests
├─ index.php / .htaccess                  # 禁止 Web 暴露源码
└─ sqlitool/
   ├─ client.py / payloads.py / detect.py / extract.py
   ├─ brute.py / rce.py / xss.py / webshell.py
   └─ webapp.py / console.py / cli.py
```

---

## ⚠️ 安全与合规声明

- 本工具**仅用于本人拥有或已获书面授权的本地实验环境**（DVWA / phpstudy）。
- WebShell 模块带随机口令、仅单命令执行、可一键自毁，**不写持久化、不反弹连接**。
- 每次实验结束后请确认 `uploads` 目录为空，避免可执行文件残留在 Web 根目录。
- **请勿将本工具用于任何未授权目标，否则后果自负。**

---

<p align="center">
  <sub>DVWA 安全测试工具集 v1.0.0 · 仅供本地授权测试环境</sub>
</p>
