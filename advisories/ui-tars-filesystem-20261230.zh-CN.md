# UI-TARS：更新关了网络洞，没关文件夹洞

[English](ui-tars-filesystem-20261230.md)

简版：ByteDance UI-TARS 1.2.30（2026-12-30）关了网络洞
CVE-2026-81735，但 StepSecurity 同日实测
`@agent-infra/mcp-server-filesystem` 1.2.30，两个老
`validatePath` 洞还在：符号链接逃逸（ByteDance 包无对应 CVE）+
前缀绕过（CVE-2026-150238 覆盖到 1.2.29，实测延到 1.2.30）。
npm 全部 72 个版本中招，无修复版，仓库 11 月已归档。stdio 模式
一样中招。克隆带符号链接的仓库，agent 读/写链接路径就能读
`~/.ssh` 私钥、覆写 `.zshrc`、新建 `authorized_keys`。
`npm audit` 两个 CVE 都不报，`audit fix --force` 还降级到同样
有洞的 1.1.10 并报 0 漏洞。

做法：移除该包，换官方 `@modelcontextprotocol/server-filesystem`，
检查 `.zshrc`/`.bashrc`/`authorized_keys`。

local-ai-audit 现不能检测此项。拟加只读检查：MCP 配置/lockfile/
npx 缓存里任意版本该包、指向仓库外的符号链接、日志字符串。不声称
文件系统洞已被利用。

源：https://www.stepsecurity.io/blog/bytedance-ui-tars-cve-2026-81735-filesystem-server-escape
