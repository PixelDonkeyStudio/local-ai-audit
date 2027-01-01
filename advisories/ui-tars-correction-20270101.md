# Correction: UI-TARS fix landed Dec 30; localhost is not a boundary

[简体中文](ui-tars-correction-20270101.zh-CN.md)

Correction to our Dec 30 UI-TARS advisory: a fix did land on Dec 30.
npm `mcp-http-server` 1.2.5 and `@agent-infra/mcp-server-commands/filesystem/browser` 1.2.30 change the default bind from `::` to `127.0.0.1` (CVE-2026-81735). Our earlier "no fix" wording is outdated for that bind issue, and we are correcting it.

What has not changed: the fix adds no authentication and no Host/Origin check. DNS rebinding (GHSA-h392-jwjc-v348) remains open in 1.2.30, and the filesystem `validatePath()` prefix/symlink escape was not changed in 1.2.30. Our remove/switch advice stands.

Related, same week: artokun/comfyui-mcp CVE-2026-162197 (≤1.0.1, fixed in 1.1.0) — the Panel UI-bridge WebSocket did not verify Origin, so a malicious web page could reach the local bridge. No known in-the-wild exploitation was reported in the sources we read.

Localhost is not a boundary. Honest limit: current local-ai-audit / H3 pack do not detect these yet. Proposed read-only checks: UI-TARS package versions in MCP config/lockfiles (<1.2.30 high risk; 1.2.30 still warn on HTTP mode), `--port` without `--host`, and comfyui-mcp <1.1.0.

Sources: cvewire.com (Dec 31 correction), corgea.com, blog.barrack.ai, tenable.com/cve/CVE-2026-162197, github.com/artokun/comfyui-mcp
