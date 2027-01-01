# Malicious MCP packages: remove it before you restart it

[简体中文](malicious-mcp-20270101.zh-CN.md)

Three waves of malicious MCP packages landed Dec 29–31, 2026:

- PyPI fake wallet MCP stealers (`metamask-mcp`, `phantom-mcp`, `okx-mcp`, `rabby-mcp`; MAL-2026-22514..22517) that steal on install/import. There is no patched version — the package itself is the payload.
- Fake `mcp-*-kit` packages (MAL-2026-22458..22465).
- `@ironwallet/mcp-server` 1.3.1/1.3.2 (MAL-2026-22491, removed).
- Dec 31 additions: `mcp-usdt-invoice` 1.0.0 and `usdt-invoice-no-kyc` 1.2.1 (MAL-2026-22534/22536) — fake USDT invoice links; no install hooks or data theft found in the reports we read.

Timing that matters today: per SafeDep via Jan 1 write-ups, the wave 2–4 wallet stealers need a second start at least 2 days after the first before developer data can reach the operator, with the earliest window opening today, Jan 1, 18:14 EST (23:14 UTC). If one of these is sitting in your MCP config, remove it before you restart your agent — "read-only" tools are not safe when the server itself is the malware.

Do this: search your MCP configs, lockfiles and shell history for the names above and for unpinned `npx -y` / `uvx` commands; delete the entries and the installed packages; if a stealer already ran twice, rotate wallet keys and any API keys the agent could read.

Honest limit: current local-ai-audit does not detect any of this. Proposed read-only checks: the package names above in MCP configs/lockfiles, unpinned `npx -y`/`uvx` commands, and persistence paths — presence only, never secret values.
