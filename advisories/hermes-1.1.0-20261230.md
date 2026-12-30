# Hermes: the safe floor moved to 1.1.0

[简体中文](hermes-1.1.0-20261230.zh-CN.md)

Short version: Hermes Agent shipped five advisories Dec 29–30
(3 high, 2 medium), all fixed in 1.1.0; current is 1.1.2. This
supersedes the earlier 1.0.1 floor for CVE-2026-162417. Highlights:
dashboard GHSA-hg2m-hp4w-q3cf / CVE-2026-153027 (8.8,
0.18.0–0.23.3) — clicking an external link while the dashboard is
open can run commands locally; Kanban GHSA-48fj-w457-wgp8 (7.0, to
0.23.6) — a repo used as task workspace can run its code before the
agent; session recovery (7.0, 0.21.6–1.0.8); two plugin mediums
(6.7). Trap: PyPI `hermes-agent` stops at affected 0.19.0 — pip
installs cannot upgrade; move to the official installer.

Do this: upgrade to at least 1.1.0 (1.1.2 current), via the official
installer if you installed from PyPI.

local-ai-audit does not currently detect this. A read-only check is
proposed: flag Hermes <1.1.0 and pip-installed hermes-agent.

Source: https://arviser.com/guides/ai-security-week-2026-12-30
