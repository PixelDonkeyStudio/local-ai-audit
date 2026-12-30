# Hermes：安全线抬高了，至少 1.1.0

[English](hermes-1.1.0-20261230.md)

简版：Hermes Agent Dec 29–30 发了五条 advisory（3 高 2 中），
全在 1.1.0 修复，当前 1.1.2。修正今早 CVE-2026-162417 的
1.0.1 安全线。重点：dashboard GHSA-hg2m-hp4w-q3cf /
CVE-2026-153027（8.8，0.18.0–0.23.3）dashboard 开着点外站链接
就能本机跑命令；Kanban GHSA-48fj-w457-wgp8（7.0，到 0.23.6）
任务 workspace 仓库能抢在 agent 前跑代码；session recovery
7.0（0.21.6–1.0.8）；两条插件中危 6.7。陷阱：PyPI
`hermes-agent` 停在有洞的 0.19.0，pip 装的升无可升，换官方
安装器。

做法：升到至少 1.1.0（当前 1.1.2）。

local-ai-audit 现不能检测此项。拟加只读检查：flag Hermes <1.1.0
和 pip 安装的 hermes-agent。

源：https://arviser.com/guides/ai-security-week-2026-12-30
