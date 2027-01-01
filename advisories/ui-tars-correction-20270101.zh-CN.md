# 更正：UI-TARS 修复 12 月 30 日已落地；localhost 不是边界

[English](ui-tars-correction-20270101.md)

更正我们 12 月 30 日的 UI-TARS 公告：修复其实在 12 月 30 日已经落地。
npm `mcp-http-server` 1.2.5 与 `@agent-infra/mcp-server-commands/filesystem/browser` 1.2.30 把默认绑定从 `::` 改为 `127.0.0.1`（CVE-2026-81735）。我们此前“无修复”的说法对这个绑定问题已过时，现予更正。

没变的是：该修复不加认证、不查 Host/Origin。DNS rebinding（GHSA-h392-jwjc-v348）在 1.2.30 中仍未修，filesystem 的 `validatePath()` 前缀/符号链接逃逸在 1.2.30 里也未改。“删掉/换官方”的建议不变。

同周相关一条：artokun/comfyui-mcp CVE-2026-162197（≤1.0.1，1.1.0 修复）——Panel UI-bridge WebSocket 不验 Origin，恶意网页可连本地桥。我们读到的来源未报已知在野利用。

localhost 不是边界。诚实说明：当前 local-ai-audit / H3 pack 还检测不了这些。拟加只读检查：MCP 配置/lockfile 里 UI-TARS 包版本（<1.2.30 高危、1.2.30 的 HTTP 模式仍警告）、`--port` 无 `--host`、comfyui-mcp <1.1.0。

来源：cvewire.com（12 月 31 日更正）、corgea.com、blog.barrack.ai、tenable.com/cve/CVE-2026-162197、github.com/artokun/comfyui-mcp
