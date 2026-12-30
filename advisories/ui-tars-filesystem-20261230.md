# UI-TARS: updating closed the network hole, not the folder

[简体中文](ui-tars-filesystem-20261230.zh-CN.md)

Short version: ByteDance UI-TARS 1.2.30 (2026-12-30) closed the
network hole CVE-2026-81735, but StepSecurity tested
`@agent-infra/mcp-server-filesystem` 1.2.30 the same day and found
two older `validatePath` flaws still present: symlink escape (no CVE
for the ByteDance package) and prefix bypass (CVE-2026-150238,
listed to 1.2.29, tested present in 1.2.30). All 72 npm versions
affected, no fixed release, repo archived in November. stdio mode
is affected too — "switch to stdio" does not fix the filesystem
package. Cloning a repo with a symlink lets an agent reading/writing
the link path reach `~/.ssh` keys, overwrite `.zshrc`, or create
`authorized_keys`. `npm audit` reports neither CVE, and
`audit fix --force` downgrades to equally affected 1.1.10 while
reporting 0 vulnerabilities.

Do this: remove `@agent-infra/mcp-server-filesystem`, switch to the
official `@modelcontextprotocol/server-filesystem`, and check
`.zshrc`/`.bashrc`/`authorized_keys` for unexpected changes.

local-ai-audit does not currently detect this. A read-only check is
proposed: flag any version of the package in MCP configs, lockfiles
and npx caches, symlinks pointing outside the repo, and the log
string `symlink target outside allowed directories`. No claim is
made that the filesystem flaws were exploited; exploitation reports
concern the 81735 network hole.

Source: https://www.stepsecurity.io/blog/bytedance-ui-tars-cve-2026-81735-filesystem-server-escape
