"""Command-line interface for local-ai-audit (read-only)."""
from __future__ import annotations

import argparse
import json
import sys

from .audit import run_audit

_ICONS = {"critical": "✖", "high": "▲▲", "medium": "▲", "low": "·", "info": "·"}

_TEXT = {
    "en": {
        "title": "local-ai-audit — local AI exposure check (read-only)",
        "verdict": "verdict", "score": "risk score",
        "listeners": "Local AI services listening",
        "none_listening": "none of the known local-AI ports are listening",
        "local_only": "localhost only", "exposed": "EXPOSED beyond localhost",
        "findings": "Findings", "no_findings": "No exposure findings. "
        "Known services are bound to localhost or not running.",
        "fix": "fix", "incomplete": "incomplete",
        "note": "Read-only: nothing was changed. A clean result covers the "
        "checks above only — it does not audit your firewall, router "
        "port-forwarding, or tunnels.",
    },
    "zh": {
        "title": "local-ai-audit — 本地 AI 暴露面体检（只读）",
        "verdict": "判定", "score": "风险分",
        "listeners": "正在监听的本地 AI 服务",
        "none_listening": "已知本地 AI 端口都没有在监听",
        "local_only": "仅本机", "exposed": "已暴露到本机之外",
        "findings": "发现", "no_findings": "没有暴露问题。已知服务都只绑定本机，或没有运行。",
        "fix": "修法", "incomplete": "检查不完整",
        "note": "只读检查：没有改动任何东西。干净结果只覆盖上面的检查项"
        "——不审计防火墙、路由器端口转发或隧道。",
    },
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="local-ai-audit",
        description="Read-only exposure audit for local AI services "
                    "(Ollama, llama.cpp, ComfyUI, LM Studio, ...). "
                    "本地 AI 服务暴露面只读体检。")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="run the audit (default)")
    for p in (parser, scan):
        p.add_argument("--json", action="store_true", help="JSON output")
        p.add_argument("--lang", choices=("en", "zh"), default="en",
                       help="output language / 输出语言 (default: en)")
        p.add_argument("--config", action="append", default=[], metavar="PATH",
                       help="config file to scan read-only (repeatable)")
        p.add_argument("--comfyui-dir", action="append", default=[],
                       metavar="PATH",
                       help="ComfyUI folder (or custom_nodes, or the "
                            "ComfyUI-Easy-Use folder) to check read-only "
                            "against CVE-2026-155917 (repeatable)")
        p.add_argument("--envkit-dir", action="append", default=[],
                       metavar="PATH",
                       help="project folder (or envkit.json) to review "
                            "read-only for EnvKit CVE-2026-156561: lists "
                            "envkit.json processes/tasks and Composer/npm "
                            "clone scripts, never executes them (repeatable)")
        p.add_argument("--envkit-version", default=None, metavar="VERSION",
                       help="your EnvKit app version, e.g. 1.0.12; "
                            "versions before 1.0.13 are flagged "
                            "(CVE-2026-156561)")
        p.add_argument("--mcp-memory-dir", action="append", default=[],
                       metavar="PATH",
                       help="project folder (or requirements/MCP config/"
                            "compose file) to check read-only for the "
                            "mcp-memory-service 2026-12-22 CVE batch "
                            "(CVE-2026-157275 to CVE-2026-157293): version "
                            "pins below 13.6.0, non-loopback "
                            "MCP_SSE_HOST/MCP_HTTP_HOST, default/"
                            "placeholder MCP_API_KEY (repeatable)")
        p.add_argument("--mcp-memory-version", default=None,
                       metavar="VERSION",
                       help="your installed mcp-memory-service version, "
                            "e.g. 11.9.0; versions below 13.6.0 are flagged")
        p.add_argument("--mcp-shell-dir", action="append", default=[],
                       metavar="PATH",
                       help="project folder (or requirements/MCP config/"
                            "compose file) to check read-only for "
                            "mcp-shell-server CVE-2026-85735 "
                            "(GHSA-56qh-7rgp-wfgr): version pins below "
                            "1.1.2, upgrade reminder below 1.1.15, and "
                            "git in ALLOW_COMMANDS/ALLOW_PATTERNS "
                            "(repeatable)")
        p.add_argument("--mcp-shell-version", default=None,
                       metavar="VERSION",
                       help="your installed mcp-shell-server version, "
                            "e.g. 1.1.1; versions below 1.1.2 are "
                            "flagged for CVE-2026-85735")
        p.add_argument("--fastmcp-dir", action="append", default=[],
                       metavar="PATH",
                       help="project folder to check read-only for the "
                            "FastMCP 2026-12-22 advisories (lead "
                            "GHSA-c2xp-w798-5c6j): fastmcp/fastmcp-slim/"
                            "fastmcp-tasks pins below 3.4.17/4.2.11 and "
                            "any 2.x (repeatable)")
        p.add_argument("--fastmcp-version", default=None, metavar="VERSION",
                       help="your installed fastmcp version, e.g. 2.14.0; "
                            "2.x and below 3.4.17/4.2.11 are flagged")
        p.add_argument("--ggml-rpc-dir", action="append", default=[],
                       metavar="PATH",
                       help="folder to check read-only for llama.cpp "
                            "ggml-rpc CVE-2026-158483: rpc-server "
                            "references, non-loopback binds, build "
                            "<=b13638; never connects to the server "
                            "(repeatable)")
        p.add_argument("--ggml-rpc-build", default=None, metavar="BUILD",
                       help="your llama.cpp build, e.g. b13638; builds "
                            "at/below b13638 are flagged")
        p.add_argument("--open-webui-dir", action="append", default=[],
                       metavar="PATH",
                       help="folder (or compose/.env/requirements/"
                            "pyproject/dist-info METADATA file) to "
                            "check read-only for Open WebUI "
                            "CVE-2026-154786 (>=0.13.0 <0.13.5, "
                            "terminal-connection preview escape) and "
                            "CVE-2026-154691 (>=0.6.16 <0.12.4, "
                            "chat-link session-token XSS): version "
                            "pins, ENABLE_TOOL_SERVERS state, and "
                            "terminal/tool-server connection config "
                            "presence (values never printed) "
                            "(repeatable)")
        p.add_argument("--open-webui-version", default=None,
                       metavar="VERSION",
                       help="your installed Open WebUI version, e.g. "
                            "0.13.4; >=0.6.16 <0.12.4 and >=0.13.0 "
                            "<0.13.5 are flagged for the two CVEs")
        p.add_argument("--n8n-dir", action="append", default=[],
                       metavar="PATH",
                       help="folder (or package/compose/.env/workflow-"
                            "JSON file) to check read-only for n8n "
                            "CVE-2026-159204: affected version pins, "
                            "OPENAI_CUSTOM_HEADERS presence (value "
                            "never printed), and external base URLs on "
                            "NVIDIA/Azure AI Foundry/Custom Endpoint/"
                            "Custom Model Endpoint nodes (repeatable)")
        p.add_argument("--n8n-version", default=None, metavar="VERSION",
                       help="your installed n8n version, e.g. 3.8.0; "
                            ">=2.22.0 <2.50.19, >=3.0.0 <3.7.5 and "
                            "3.8.0 are flagged")
        p.add_argument("--n8n-allow-host", action="append", default=[],
                       metavar="HOST",
                       help="custom-endpoint host you intended (your "
                            "provider); also allows its subdomains. "
                            "Loopback is always allowed (repeatable)")
        p.add_argument("--all-ports", action="store_true",
                       help="also report exposed ports that are not known "
                            "local-AI services")
        p.add_argument("--probe", action="store_true",
                       help="also send one HTTP GET to 127.0.0.1 on each "
                            "listening known port to confirm unauthenticated "
                            "access (loopback only, off by default)")
        p.add_argument("--no-env", action="store_true",
                       help="skip environment-variable checks")
        p.add_argument("--no-sockets", action="store_true",
                       help="skip listening-socket enumeration (config/env only)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_audit(
        config_paths=args.config,
        comfyui_dirs=args.comfyui_dir,
        envkit_dirs=args.envkit_dir,
        envkit_version=args.envkit_version,
        mcp_memory_dirs=args.mcp_memory_dir,
        mcp_memory_version=args.mcp_memory_version,
        mcp_shell_dirs=args.mcp_shell_dir,
        mcp_shell_version=args.mcp_shell_version,
        fastmcp_dirs=args.fastmcp_dir,
        fastmcp_version=args.fastmcp_version,
        ggml_rpc_dirs=args.ggml_rpc_dir,
        ggml_rpc_build=args.ggml_rpc_build,
        open_webui_dirs=args.open_webui_dir,
        open_webui_version=args.open_webui_version,
        n8n_dirs=args.n8n_dir,
        n8n_version=args.n8n_version,
        n8n_allow_hosts=args.n8n_allow_host,
        all_ports=args.all_ports,
        probe=args.probe,
        check_env=not args.no_env,
        check_sockets=not args.no_sockets,
    )
    if args.json:
        print(json.dumps(result.to_dict(args.lang), indent=2, ensure_ascii=False))
        return result.exit_code()

    t = _TEXT[args.lang]
    print(t["title"])
    print(f"  {t['verdict']}: {result.verdict}   {t['score']}: {result.risk_score}/100")
    if result.incomplete:
        print(f"  {t['incomplete']}: {result.incomplete_reason}")
    print(f"\n{t['listeners']}:")
    if not result.listeners:
        print(f"  {t['none_listening']}")
    for listener in result.listeners:
        scope = t["local_only"] if listener.scope == "loopback" else t["exposed"]
        name = listener.service or "?"
        print(f"  {listener.address}:{listener.port}  {name}  [{scope}]")
    print(f"\n{t['findings']}:")
    if not result.findings:
        print(f"  {t['no_findings']}")
    for finding in result.findings:
        icon = _ICONS.get(finding.severity, "·")
        message = finding.message_zh if args.lang == "zh" else finding.message_en
        fix = finding.fix_zh if args.lang == "zh" else finding.fix_en
        print(f"  {icon} [{finding.severity}] {finding.rule}: {message}")
        if finding.evidence:
            print(f"      {finding.evidence}")
        if fix:
            print(f"      {t['fix']}: {fix}")
    print(f"\n{t['note']}")
    return result.exit_code()


if __name__ == "__main__":
    sys.exit(main())
