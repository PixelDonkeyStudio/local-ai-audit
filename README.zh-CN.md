# local-ai-audit

[English](README.md) | 简体中文

**本地 AI 只有绑定 localhost 才算本地。一条命令查清楚。**

![local-ai-audit — terminal](assets/demo.svg)

`local-ai-audit` 是一个小巧、零依赖、**只读**的暴露面体检工具，面向在
8/16 GB 显卡上跑本地 AI 的用户。Ollama、ComfyUI、llama.cpp server、
LM Studio 这些服务大多**没有内置鉴权**——绑在 `127.0.0.1` 上很安全，
但只要出现一个 `0.0.0.0`、一个 `--listen`、或一次 Docker 端口发布，
你网络里的人（如果还做了端口转发，就是整个互联网）就能用你的显卡、
看你的提示词，甚至——通过 ComfyUI/Jupyter——执行代码。

它只检查、不改动任何东西：

- **监听端口**——枚举正在监听的 TCP 套接字（Linux 读 `/proc`，其他系统
  只读调用 `netstat`/`ss`），标记绑定到本机之外的已知本地 AI 服务：
  Ollama `11434`、llama.cpp/LocalAI `8080`、ComfyUI `8188`、
  LM Studio `1234`、Jan `1337`、text-generation-webui `5000`、
  KoboldCpp `5001`、Gradio/SD WebUI `7860`、vLLM `8000`、
  Open WebUI `3000`、Jupyter `8888`、InvokeAI `9090`。
  严重程度按暴露后果分级：ComfyUI/Jupyter/Gradio（可执行代码）为
  critical，模型服务为 high，有鉴权的前端为 medium；局域网绑定比
  全网卡绑定低一档，公网绑定直接 critical。
- **环境变量**——`OLLAMA_HOST=0.0.0.0`、`OLLAMA_ORIGINS=*`、
  `GRADIO_SERVER_NAME`、`LLAMA_ARG_HOST` 等。
- **你指定的配置文件**（`--config`，可重复）——`host: 0.0.0.0`、
  裸 `--listen`、Gradio `share=True` 公网隧道、CORS 通配、鉴权被关、
  Jupyter token 为空、明文密钥（**报告里值会被脱敏，绝不打印原文**）。
- **可选 `--probe`**——对每个正在监听的已知端口向 `127.0.0.1` 发一个
  HTTP GET，确认是否无鉴权可访问。只连回环地址，默认关闭；不加这个
  参数就不会有任何网络连接。
- **ComfyUI-Easy-Use 版本**（`--comfyui-dir`，可重复）——读已装节点包的
  版本号，对照 CVE-2026-155917（1.3.6–1.4.2：别人分享的工作流里
  simpleMath 公式能通过 `eval()` 执行 Python）。还会读
  `py/libs/math.py`，打过补丁的 main 版不会被误报。警告全文：
  [advisories/CVE-2026-155917.zh-CN.md](advisories/CVE-2026-155917.zh-CN.md)

- **EnvKit 项目配置**（`--envkit-dir`，可重复，加 `--envkit-version`）
  ——列出 `envkit.json` processes/tasks 与 Composer/npm clone scripts
  里的仓库自带命令（CVE-2026-156561：EnvKit 1.0.13 之前可能未经确认
  就执行，包括经 MCP 触发）。只读，绝不执行；不会自己检测你的 EnvKit
  应用版本。警告全文：
  [advisories/CVE-2026-156561.zh-CN.md](advisories/CVE-2026-156561.zh-CN.md)

- **mcp-memory-service CVE 批次**（`--mcp-memory-dir`，可重复，加
  `--mcp-memory-version`）——只读检查项目文件夹，对照 VulnCheck
  2026-12-22 发布的 19 个 CVE 编号（CVE-2026-157275 至
  CVE-2026-157293，漏洞上游早已修复；13.6.0 是安全线）：低于 13.6.0
  的版本钉、非回环的 `MCP_SSE_HOST`/`MCP_HTTP_HOST`、默认/占位
  `MCP_API_KEY`（脱敏、绝不打印原文）。警告全文：
  [advisories/mcp-memory-service-cve-wave-20261222.zh-CN.md](advisories/mcp-memory-service-cve-wave-20261222.zh-CN.md)

- **mcp-shell-server CVE-2026-85735**（`--mcp-shell-dir`，可重复，加
  `--mcp-shell-version`）——只读检查项目文件夹，对照
  GHSA-56qh-7rgp-wfgr（1.1.2 之前，白名单里的 git 能用未过滤的
  `git -c` 配置项如 `core.fsmonitor` 执行任意命令）：低于 1.1.2 的
  版本钉、低于 1.1.15（2026-12-22 PyPI 当前版）的升级提醒、以及
  `ALLOW_COMMANDS`/`ALLOW_PATTERNS` 里的 git。警告全文：
  [advisories/CVE-2026-85735.zh-CN.md](advisories/CVE-2026-85735.zh-CN.md)

- **FastMCP 2026-12-22 公告**（`--fastmcp-dir`，可重复，加
  `--fastmcp-version`）——只读检查项目文件夹，对照 3.4.17/4.2.11
  修复的五条 GHSA（最重 GHSA-c2xp-w798-5c6j，CVSS 3.1 8.8，恶意
  MCP 服务器→客户端代码执行）：低于修复线的
  fastmcp/fastmcp-slim/fastmcp-tasks 版本钉和任何 2.x（2.x 无补丁
  版）。警告全文：
  [advisories/fastmcp-2026-12-22.zh-CN.md](advisories/fastmcp-2026-12-22.zh-CN.md)

- **llama.cpp ggml-rpc CVE-2026-158483**（`--ggml-rpc-dir`，可重复，
  加 `--ggml-rpc-build`；主扫描含 50052 端口）——b13638 及以下
  `deserialize_tensor()` 未授权堆越界，2026-12-23 尚无修复版。
  标记非回环绑定和 b13638 及以下 build；绝不连接 RPC 服务器。
  警告全文：
  [advisories/CVE-2026-158483.zh-CN.md](advisories/CVE-2026-158483.zh-CN.md)

- **Open WebUI CVE-2026-154786 + CVE-2026-154691**
  （`--open-webui-dir`，可重复，加 `--open-webui-version`）——
local-ai-audit scan --n8n-dir ./project          # n8n CVE-2026-159204，修复版 2.50.19/3.7.5/3.8.1
  本地聊天界面连着终端：>=0.13.0 <0.13.5 且 Tool Servers 开启、
  配了终端服务器连接时，Browser 标签页预览的页面能逃出预览路径、
  用连接密钥在终端主机上跑命令（CVSS v3.1 9.6；0.13.5 修复；
  默认安装没连终端不受影响）；>=0.6.16 <0.12.4 上特制聊天链接
  能在已登录会话执行脚本并读走 session token（CVSS v3.1 8.1；
  0.12.4 修复）。每条 CVE 按自己的区间判——0.12.4–0.12.x 两条
  都不命中。标记版本钉（compose 镜像 tag、pip 钉、dist-info）、
  `ENABLE_TOOL_SERVERS` 明确状态、终端/tool-server 连接配置
  存在性（值绝不打印）。警告全文：
  [advisories/CVE-2026-154786.zh-CN.md](advisories/CVE-2026-154786.zh-CN.md)


- **n8n CVE-2026-159204**（`--n8n-dir`，可重复，加
  `--n8n-version` 和 `--n8n-allow-host`）——自定义 endpoint 会
  继承宿主密钥：>=2.22.0 <2.50.19、>=3.0.0 <3.7.5 和 3.8.0 上，
  NVIDIA / Azure AI Foundry / Custom Endpoint / Custom Model
  Endpoint 节点会把宿主 `OPENAI_CUSTOM_HEADERS` 密钥发往工作流
  作者填的任意 base URL（CVSS v4 7.1；修复版 2.50.19 / 3.7.5 /
  3.8.1）。标记受影响版本钉、env/compose 文件里
  `OPENAI_CUSTOM_HEADERS` 是否存在（值绝不打印）、工作流 JSON
  里这些节点指向的外部 base URL host（回环默认放行，服务商用
  `--n8n-allow-host` 加白）。警告全文：
  [advisories/CVE-2026-159204.zh-CN.md](advisories/CVE-2026-159204.zh-CN.md)

纯 Python 标准库。输出支持英文/中文（`--lang zh`），人类可读或
`--json` 给 CI/agent 用。

## 安装

```bash
git clone https://github.com/PixelDonkeyStudio/local-ai-audit.git
cd local-ai-audit
pip install .
# 或免安装直接跑：
PYTHONPATH=src python -m local_ai_audit scan
```

## 用法

```bash
local-ai-audit scan                      # 端口 + 环境变量
local-ai-audit scan --lang zh            # 中文输出
local-ai-audit scan --config comfyui.yaml --config run.bat
local-ai-audit scan --all-ports          # 未知暴露端口也报
local-ai-audit scan --probe --json       # 确认无鉴权访问
local-ai-audit scan --comfyui-dir ~/ComfyUI   # Easy-Use CVE-2026-155917 检查
local-ai-audit scan --envkit-dir ./project --envkit-version 1.0.12  # EnvKit CVE-2026-156561
local-ai-audit scan --mcp-memory-dir ./project   # mcp-memory-service CVE 批次，安全线 13.6.0
local-ai-audit scan --mcp-shell-dir ./project    # mcp-shell-server CVE-2026-85735，1.1.2 修复
local-ai-audit scan --fastmcp-dir ./project      # FastMCP 2026-12-22 公告，3.4.17/4.2.11 修复
local-ai-audit scan --ggml-rpc-build b13638      # llama.cpp ggml-rpc CVE-2026-158483，至 b13638
local-ai-audit scan --open-webui-dir ./project   # Open WebUI CVE-2026-154786/154691，修复版 0.13.5/0.12.4
```

示例：

```text
local-ai-audit — 本地 AI 暴露面体检（只读）
  判定: EXPOSED   风险分: 25/100

正在监听的本地 AI 服务:
  已知本地 AI 端口都没有在监听

发现:
  ▲▲ [high] env-bind-all: OLLAMA_HOST=0.0.0.0:11434 会让 Ollama 监听所有网卡。
      OLLAMA_HOST=0.0.0.0:11434
      修法: 把 OLLAMA_HOST 改为 127.0.0.1（或删掉），除非你确实要给其他机器提供服务。
```

### 判定与退出码（CI 友好）

| 判定         | 含义                                             | 退出码 |
|--------------|--------------------------------------------------|--------|
| `OK`         | 已知服务只绑本机，或没有运行                     | 0      |
| `WARNING`    | 中/低风险发现（如 CORS 通配）                    | 1      |
| `EXPOSED`    | 高/严重：本机之外可达                            | 2      |
| `INCOMPLETE` | 有检查没跑成（无套接字来源、配置文件读不了）     | 3      |

## 为什么做这个

暴露在外的本地 AI 服务每天都被扫描器发现：绑了 `0.0.0.0` 的 Ollama
会被陌生人白用，暴露的 ComfyUI 会被拿去挖矿。修法通常就一行——绑
`127.0.0.1`——但前提是你得先知道。我们是在给自己的 8/16 GB 工作站
做体检时做的这个工具；现在每个服务常驻运行前都要先过这一关。
配套工具：[gguf-guard](https://github.com/PixelDonkeyStudio/gguf-guard) 在运行前
扫模型文件，local-ai-audit 在服务启动后查暴露面。

## 局限

- **只读且本地**：绝不改配置、绝不发送凭据，不加 `--probe` 就绝不
  建立网络连接。它也看不到你的防火墙规则、路由器端口转发、
  Tailscale/ngrok 隧道或服务前面的反向代理——绑了 localhost 但套了
  公网隧道，照样是公网可达。
- 服务按端口号惯例识别；别的程序占了 `11434` 也会被报成 Ollama。
  用 `--all-ports` 查看所有暴露端口。
- 配置扫描只对你指定的文件做模式匹配，不会满磁盘找配置；扫干净
  不等于配置绝对安全。

## 开发

```bash
python -m unittest discover -s tests -v
```

测试使用合成的 `/proc`/`netstat`/`ss` 输出、合成配置文件，以及回环
HTTP 服务器测 probe——不需要真实服务。

## 许可证

MIT © 2026 PixelDonkeyStudio。PixelDonkeyStudio 面向 8/16 GB 显卡的
本地 AI 工具链之一——见 https://pixeldonkeystudio.com
