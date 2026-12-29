"""Read-only exposure audit for local AI services.

Nothing here changes system state: listening sockets are enumerated from
/proc or read-only netstat/ss output, environment variables are read,
config files are read as text, and the optional probe is a single HTTP
GET to 127.0.0.1 on a known local-AI port. No service is contacted over
the network by default, and no credentials are ever sent or printed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

# port -> (service name, exposed severity, note key)
KNOWN_SERVICES: dict[int, tuple[str, str]] = {
    11434: ("Ollama", "high"),               # no built-in auth
    8080: ("llama.cpp server / LocalAI", "high"),  # api-key optional
    8188: ("ComfyUI", "critical"),           # workflows/nodes = code exec
    1234: ("LM Studio", "high"),
    1337: ("Jan", "high"),
    5000: ("text-generation-webui API", "high"),
    5001: ("KoboldCpp", "high"),
    7860: ("Gradio / Stable Diffusion WebUI", "critical"),
    8000: ("vLLM", "high"),                  # api-key optional
    3000: ("Open WebUI", "medium"),          # normally has auth
    8888: ("Jupyter", "critical"),           # code exec if tokenless
    9090: ("InvokeAI", "high"),
    50052: ("llama.cpp ggml-rpc-server", "high"),  # unauthenticated RPC
}

SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _downgrade(severity: str, steps: int = 1) -> str:
    idx = max(0, _SEVERITY_ORDER.index(severity) - steps)
    return _SEVERITY_ORDER[idx]


@dataclass
class Listener:
    address: str
    port: int
    family: str = "ipv4"
    pid: int | None = None
    process: str | None = None

    @property
    def service(self) -> str | None:
        known = KNOWN_SERVICES.get(self.port)
        return known[0] if known else None

    @property
    def scope(self) -> str:
        """loopback | all-interfaces | lan | public | other"""
        if self.address in ("*", ""):
            return "all-interfaces"
        try:
            ip = ipaddress.ip_address(self.address)
        except ValueError:
            return "other"
        if ip.is_unspecified:
            return "all-interfaces"
        if ip.is_loopback:
            return "loopback"
        # Explicit RFC1918 / link-local / ULA ranges: ip.is_private also
        # matches documentation ranges, which must count as public here.
        lan_networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                        "169.254.0.0/16", "fc00::/7", "fe80::/10")
        if any(ip in ipaddress.ip_network(net) for net in lan_networks
               if ip.version == ipaddress.ip_network(net).version):
            return "lan"
        return "public"


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    message_en: str
    message_zh: str
    fix_en: str = ""
    fix_zh: str = ""
    evidence: str = ""
    service: str | None = None
    port: int | None = None

    def to_dict(self, lang: str = "en") -> dict:
        d = asdict(self)
        d["message"] = self.message_zh if lang == "zh" else self.message_en
        d["fix"] = self.fix_zh if lang == "zh" else self.fix_en
        return d


@dataclass
class AuditResult:
    verdict: str  # OK | WARNING | EXPOSED | INCOMPLETE
    risk_score: int
    listeners: list[Listener] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    probes: list[dict] = field(default_factory=list)
    incomplete: bool = False
    incomplete_reason: str = ""

    def exit_code(self) -> int:
        return {"OK": 0, "WARNING": 1, "EXPOSED": 2, "INCOMPLETE": 3}[self.verdict]

    def to_dict(self, lang: str = "en") -> dict:
        return {
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "incomplete": self.incomplete,
            "incomplete_reason": self.incomplete_reason,
            "listeners": [
                {**asdict(l), "service": l.service, "scope": l.scope}
                for l in self.listeners
            ],
            "findings": [f.to_dict(lang) for f in self.findings],
            "probes": self.probes,
        }


# --------------------------------------------------------------------------
# Listening-socket enumeration (read-only)
# --------------------------------------------------------------------------

def _proc_ipv4(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    return socket.inet_ntoa(raw[::-1])


def _proc_ipv6(hex_ip: str) -> str:
    raw = b"".join(bytes.fromhex(hex_ip[i:i + 8])[::-1] for i in range(0, 32, 8))
    return socket.inet_ntop(socket.AF_INET6, raw)


def parse_proc_net(text: str, family: str) -> list[Listener]:
    """Parse /proc/net/tcp or tcp6 content; state 0A == LISTEN."""
    out: list[Listener] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        hex_ip, _, hex_port = parts[1].partition(":")
        try:
            port = int(hex_port, 16)
            address = _proc_ipv6(hex_ip) if family == "ipv6" else _proc_ipv4(hex_ip)
        except (ValueError, OSError):
            continue
        out.append(Listener(address=address, port=port, family=family))
    return out


_WIN_NETSTAT = re.compile(
    r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)", re.IGNORECASE | re.MULTILINE
)


def parse_netstat_windows(text: str) -> list[Listener]:
    out = []
    for addr, port, pid in _WIN_NETSTAT.findall(text):
        addr = addr.strip("[]")
        family = "ipv6" if ":" in addr else "ipv4"
        out.append(Listener(addr, int(port), family, pid=int(pid)))
    return out


_SS_LINE = re.compile(
    r"^LISTEN\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+(?:\s+users:\(\(\"([^\"]+)\",pid=(\d+))?",
    re.MULTILINE,
)


def parse_ss(text: str) -> list[Listener]:
    out = []
    for addr, port, proc, pid in _SS_LINE.findall(text):
        addr = addr.strip("[]")
        family = "ipv6" if ":" in addr else "ipv4"
        out.append(Listener(addr, int(port), family,
                            pid=int(pid) if pid else None,
                            process=proc or None))
    return out


_UNIX_NETSTAT = re.compile(
    r"^tcp[46]?\s+\d+\s+\d+\s+(\S+)[.:](\d+)\s+\S+\s+LISTEN", re.MULTILINE
)


def parse_netstat_unix(text: str) -> list[Listener]:
    out = []
    for addr, port in _UNIX_NETSTAT.findall(text):
        if addr == "*":
            addr = "0.0.0.0"
        family = "ipv6" if ":" in addr else "ipv4"
        out.append(Listener(addr, int(port), family))
    return out


def enumerate_listeners() -> list[Listener]:
    """Enumerate listening TCP sockets without changing anything.

    Raises RuntimeError if no read-only source is available.
    """
    proc_tcp = Path("/proc/net/tcp")
    if proc_tcp.exists():
        listeners: list[Listener] = []
        for name, family in (("tcp", "ipv4"), ("tcp6", "ipv6")):
            path = Path(f"/proc/net/{name}")
            if path.exists():
                listeners += parse_proc_net(
                    path.read_text(errors="replace"), family)
        return _dedupe(listeners)

    for cmd, parser in (
        (["ss", "-tlnp"], parse_ss),
        (["netstat", "-ano"], parse_netstat_windows),
        (["netstat", "-an"], parse_netstat_unix),
    ):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0 and proc.stdout:
            parsed = parser(proc.stdout)
            if parsed:
                return _dedupe(parsed)
    raise RuntimeError("no read-only socket source available (/proc, ss, netstat)")


def _dedupe(listeners: list[Listener]) -> list[Listener]:
    seen: dict[tuple[str, int], Listener] = {}
    for listener in listeners:
        seen.setdefault((listener.address, listener.port), listener)
    return sorted(seen.values(), key=lambda l: (l.port, l.address))


# --------------------------------------------------------------------------
# Listener evaluation
# --------------------------------------------------------------------------

_FIX_BIND_EN = ("Bind it to 127.0.0.1 only (e.g. host 127.0.0.1), or put it "
                "behind a firewall/VPN and enable its API key/auth if it has one.")
_FIX_BIND_ZH = "只绑定 127.0.0.1（如 host 设为 127.0.0.1），或放到防火墙/VPN 后面并开启它自带的 API key/鉴权。"


def evaluate_listeners(listeners: list[Listener],
                       all_ports: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for listener in listeners:
        known = KNOWN_SERVICES.get(listener.port)
        if known is None and not all_ports:
            continue
        scope = listener.scope
        if scope == "loopback":
            continue  # local only: the safe default, listed but not a finding
        name = known[0] if known else f"unknown service on port {listener.port}"
        name_zh = known[0] if known else f"端口 {listener.port} 上的未知服务"
        base = known[1] if known else "low"
        if scope == "public":
            severity = "critical"
        elif scope == "lan":
            severity = _downgrade(base)
        else:  # all-interfaces / other
            severity = base
        scope_en = {"all-interfaces": "all network interfaces (0.0.0.0/::)",
                    "lan": "a LAN address", "public": "a public address",
                    "other": "a non-loopback address"}[scope]
        scope_zh = {"all-interfaces": "所有网卡（0.0.0.0/::）",
                    "lan": "局域网地址", "public": "公网地址",
                    "other": "非回环地址"}[scope]
        findings.append(Finding(
            rule="exposed-port",
            severity=severity,
            category="port",
            service=name,
            port=listener.port,
            evidence=f"{listener.address}:{listener.port}",
            message_en=(f"{name} is listening on {scope_en} "
                        f"({listener.address}:{listener.port}), not just localhost. "
                        "Anyone who can reach that address can use it; most local-AI "
                        "services have no built-in authentication."),
            message_zh=(f"{name_zh} 正在监听{scope_zh}"
                        f"（{listener.address}:{listener.port}），不只是本机。"
                        "能连到这个地址的人就能用它；多数本地 AI 服务没有内置鉴权。"),
            fix_en=_FIX_BIND_EN,
            fix_zh=_FIX_BIND_ZH,
        ))
    return findings


# --------------------------------------------------------------------------
# Environment variables
# --------------------------------------------------------------------------

ENV_RULES: dict[str, tuple[str, str]] = {
    # var -> (service, kind)  kind: host | origins
    "OLLAMA_HOST": ("Ollama", "host"),
    "OLLAMA_ORIGINS": ("Ollama", "origins"),
    "LLAMA_ARG_HOST": ("llama.cpp server", "host"),
    "LLAMA_HOST": ("llama.cpp server", "host"),
    "LM_STUDIO_HOST": ("LM Studio", "host"),
    "COMFYUI_HOST": ("ComfyUI", "host"),
    "VLLM_HOST": ("vLLM", "host"),
    "GRADIO_SERVER_NAME": ("Gradio", "host"),
    "JUPYTER_HOST": ("Jupyter", "host"),
    "MCP_SSE_HOST": ("mcp-memory-service", "host"),
    "MCP_HTTP_HOST": ("mcp-memory-service", "host"),
}

_ALL_INTERFACES = ("0.0.0.0", "::", "*", "[::]")


def evaluate_env(env: dict[str, str] | None = None) -> list[Finding]:
    env = os.environ if env is None else env
    findings: list[Finding] = []
    for var, (service, kind) in ENV_RULES.items():
        value = (env.get(var) or "").strip()
        if not value:
            continue
        if kind == "host" and any(value == a or value.startswith(a + ":")
                                  for a in _ALL_INTERFACES):
            findings.append(Finding(
                rule="env-bind-all", severity="high", category="env",
                service=service, evidence=f"{var}={value}",
                message_en=(f"{var}={value} tells {service} to listen on all "
                            "network interfaces."),
                message_zh=f"{var}={value} 会让 {service} 监听所有网卡。",
                fix_en=f"Set {var} to 127.0.0.1 (or unset it) unless you "
                       "deliberately serve other machines.",
                fix_zh=f"把 {var} 改为 127.0.0.1（或删掉），除非你确实要给其他机器提供服务。",
            ))
        elif kind == "origins" and value == "*":
            findings.append(Finding(
                rule="env-cors-wildcard", severity="medium", category="env",
                service=service, evidence=f"{var}=*",
                message_en=(f"{var}=* lets any website call {service} from the "
                            "browser (CORS wildcard)."),
                message_zh=f"{var}=* 允许任何网站从浏览器调用 {service}（CORS 通配）。",
                fix_en=f"Restrict {var} to the exact origins you use.",
                fix_zh=f"把 {var} 限制为你实际使用的来源。",
            ))
    return findings


# --------------------------------------------------------------------------
# Config-file scanning (read-only, secrets redacted)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class ConfigRule:
    rule: str
    severity: str
    pattern: re.Pattern
    message_en: str
    message_zh: str
    fix_en: str
    fix_zh: str


def _rule(rule, severity, pattern, en, zh, fix_en, fix_zh):
    return ConfigRule(rule, severity, re.compile(pattern, re.IGNORECASE),
                      en, zh, fix_en, fix_zh)


CONFIG_RULES: list[ConfigRule] = [
    _rule("config-bind-all", "high",
          r"(host|server_name|listen|bind|address)\s*[:=]\s*[\"']?(0\.0\.0\.0|::|\*)",
          "Config binds a service to all network interfaces.",
          "配置文件把服务绑定到了所有网卡。",
          "Use 127.0.0.1 unless other machines must reach it.",
          "改用 127.0.0.1，除非其他机器确实需要访问。"),
    _rule("config-listen-flag", "high",
          r"--listen(?:\s*=\s*(?!127\.0\.0\.1)|\s+(?!127\.0\.0\.1)|\s*$)",
          "A bare --listen flag (ComfyUI style) listens on all interfaces.",
          "裸 --listen 参数（ComfyUI 风格）会监听所有网卡。",
          "Drop --listen, or use --listen 127.0.0.1.",
          "去掉 --listen，或改成 --listen 127.0.0.1。"),
    _rule("config-gradio-share", "high",
          r"share\s*=\s*True",
          "Gradio share=True creates a public tunnel URL to this app.",
          "Gradio share=True 会给这个应用开一个公网隧道链接。",
          "Set share=False; use your own VPN/reverse proxy if you need remote access.",
          "设为 share=False；需要远程访问时用自己的 VPN/反向代理。"),
    _rule("config-cors-wildcard", "medium",
          r"(allow_origins|cors|origins)[^\n]*(\[\"?\*\"?\]|=\s*[\"']\*[\"']|--[a-z-]*cors[a-z-]*\s+\*)",
          "CORS wildcard lets any website call this service from a browser.",
          "CORS 通配允许任何网站从浏览器调用这个服务。",
          "List the exact origins you use instead of *.",
          "列出你实际使用的来源，不要用 *。"),
    _rule("config-auth-disabled", "high",
          r"(auth|authentication|enable_auth|require_auth)\s*[:=]\s*(false|no|off|none|\"\"|'')",
          "Authentication appears to be disabled in config.",
          "配置文件里鉴权似乎被关掉了。",
          "Enable auth / set an API key, especially if the port is reachable.",
          "开启鉴权/设置 API key，尤其是端口能被别人连到时。"),
    _rule("config-jupyter-no-token", "critical",
          r"(token|password)\s*=\s*(\"\"|'')",
          "Empty Jupyter token/password means anyone who reaches it can run code.",
          "Jupyter token/密码为空，能连上的人就能执行代码。",
          "Set a token/password and bind to 127.0.0.1.",
          "设置 token/密码，并绑定 127.0.0.1。"),
    _rule("config-plaintext-secret", "medium",
          r"(api[_-]?key|secret|token|password)\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{12,}",
          "A plaintext secret is stored in this config file (value redacted).",
          "配置文件里存了明文密钥（值已脱敏）。",
          "Move secrets to environment variables; rotate this one if the file was shared.",
          "把密钥移到环境变量；如果文件分享过，轮换这个密钥。"),
]

_SECRET_LINE = re.compile(
    r"^(\s*[\w.\-]*(?:api[_-]?key|secret|token|password)[\w.\-]*\s*[:=]\s*).*$",
    re.IGNORECASE)
_BEARER = re.compile(r"(bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE)


def redact(line: str) -> str:
    line = _SECRET_LINE.sub(r"\1***redacted***", line.strip())
    line = _BEARER.sub(r"\1***redacted***", line)
    return line[:160]


def scan_config_text(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        for rule in CONFIG_RULES:
            if rule.pattern.search(line):
                # empty-token rule and plaintext-secret rule are mutually
                # exclusive by construction; keep first match per rule/line
                findings.append(Finding(
                    rule=rule.rule, severity=rule.severity, category="config",
                    message_en=rule.message_en, message_zh=rule.message_zh,
                    fix_en=rule.fix_en, fix_zh=rule.fix_zh,
                    evidence=f"{source}:{lineno}: {redact(line)}",
                ))
    return findings


def scan_config_file(path: str | Path) -> list[Finding]:
    path = Path(path)
    text = path.read_text(errors="replace")
    return scan_config_text(text, str(path))


# --------------------------------------------------------------------------
# ComfyUI-Easy-Use version check (CVE-2026-155917, read-only)
# --------------------------------------------------------------------------
# Affected: 1.3.6 through 1.4.2. The fix landed on upstream main
# (commit f552f40, 2026-12-17); as of 2026-12-21 no numbered release
# contains it, so a version in range is reported even though a main
# checkout may already be patched. To avoid crying wolf on patched
# main checkouts, py/libs/math.py is also read: if evaluate_formula
# no longer calls eval(), the finding is downgraded to info.

_EASY_USE_AFFECTED = ((1, 3, 6), (1, 4, 2))
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _parse_version(text: str) -> tuple[int, int, int] | None:
    m = _VERSION_RE.search(text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _find_easy_use_dir(path: Path) -> Path | None:
    """Accept ComfyUI root, custom_nodes dir, or the node pack itself."""
    if "easy-use" in path.name.lower() or "easy_use" in path.name.lower():
        return path if path.is_dir() else None
    for candidate in (path / "custom_nodes", path):
        if not candidate.is_dir():
            continue
        for child in sorted(candidate.iterdir()):
            name = child.name.lower()
            if child.is_dir() and ("easy-use" in name or "easy_use" in name):
                return child
    return None


def _easy_use_version(node_dir: Path) -> tuple[str, str] | None:
    """Return (version, source) from pyproject.toml or README changelog."""
    pyproject = node_dir / "pyproject.toml"
    if pyproject.is_file():
        for line in pyproject.read_text(errors="replace").splitlines():
            m = re.match(r"""\s*version\s*=\s*["']([^"']+)["']""", line)
            if m and _parse_version(m.group(1)):
                return m.group(1), "pyproject.toml"
    for readme in ("README.md", "readme.md"):
        path = node_dir / readme
        if path.is_file():
            m = re.search(r"\*\*v(\d+\.\d+\.\d+)\*\*",
                          path.read_text(errors="replace"))
            if m:
                return m.group(1), f"{readme} changelog"
    return None


def _easy_use_still_evals(node_dir: Path) -> bool | None:
    """True if py/libs/math.py still calls eval(, False if read and clean,
    None if the file is missing/unreadable (unknown, not proof either way)."""
    math_py = node_dir / "py" / "libs" / "math.py"
    if not math_py.is_file():
        return None
    try:
        text = math_py.read_text(errors="replace")
    except OSError:
        return None
    return bool(re.search(r"(?<![\w.])eval\s*\(", text))


def scan_comfyui_easy_use(path: str | Path) -> list[Finding]:
    """Check an installed ComfyUI-Easy-Use against CVE-2026-155917."""
    base = Path(path)
    node_dir = _find_easy_use_dir(base)
    if node_dir is None:
        return [Finding(
            rule="comfyui-easy-use-not-found", severity="info",
            category="version", service="ComfyUI-Easy-Use",
            evidence=str(base),
            message_en=("No ComfyUI-Easy-Use folder found under "
                        f"{base} — nothing to check for CVE-2026-155917."),
            message_zh=f"{base} 下面没找到 ComfyUI-Easy-Use 文件夹"
                       "——CVE-2026-155917 无可查对象。",
        )]
    found = _easy_use_version(node_dir)
    if found is None:
        return [Finding(
            rule="comfyui-easy-use-version-unknown", severity="low",
            category="version", service="ComfyUI-Easy-Use",
            evidence=str(node_dir),
            message_en=("ComfyUI-Easy-Use is installed but its version "
                        "could not be read (no version in pyproject.toml "
                        "or README changelog). CVE-2026-155917 affects "
                        "1.3.6-1.4.2; check the version by hand."),
            message_zh=("装了 ComfyUI-Easy-Use，但读不到版本号"
                        "（pyproject.toml 和 README 更新日志里都没有）。"
                        "CVE-2026-155917 影响 1.3.6-1.4.2，请手动确认版本。"),
            fix_en="Check the version in ComfyUI-Manager, or update the "
                   "node pack to current main.",
            fix_zh="在 ComfyUI-Manager 里看版本，或把节点包更新到最新 main。",
        )]
    version, source = found
    parsed = _parse_version(version)
    lo, hi = _EASY_USE_AFFECTED
    if parsed is None or not (lo <= parsed <= hi):
        return []  # outside the affected range: no claim either way
    still_evals = _easy_use_still_evals(node_dir)
    if still_evals is False:
        return [Finding(
            rule="comfyui-easy-use-cve-2026-155917-patched-code",
            severity="info", category="version",
            service="ComfyUI-Easy-Use",
            evidence=f"{node_dir} version {version} ({source}); "
                     "py/libs/math.py has no eval() call",
            message_en=(f"ComfyUI-Easy-Use {version} is in the "
                        "CVE-2026-155917 range (1.3.6-1.4.2), but "
                        "py/libs/math.py no longer calls eval() — this "
                        "looks like a patched main checkout. Keep it "
                        "updated; this check is not a guarantee."),
            message_zh=(f"ComfyUI-Easy-Use {version} 在 CVE-2026-155917 "
                        "影响范围内（1.3.6-1.4.2），但 py/libs/math.py "
                        "里已经没有 eval() 调用——看起来是打过补丁的 main "
                        "版本。保持更新；本检查不构成保证。"),
        )]
    return [Finding(
        rule="comfyui-easy-use-cve-2026-155917", severity="high",
        category="version", service="ComfyUI-Easy-Use",
        evidence=f"{node_dir} version {version} ({source})",
        message_en=(f"ComfyUI-Easy-Use {version} is affected by "
                    "CVE-2026-155917 (1.3.6-1.4.2): a crafted workflow "
                    "using the easy simpleMath / simpleMathDual nodes "
                    "can run Python code on this machine when loaded. "
                    "The fix is on upstream main (commit f552f40); no "
                    "numbered release contained it as of 2026-12-21."),
        message_zh=(f"ComfyUI-Easy-Use {version} 受 CVE-2026-155917 "
                    "影响（1.3.6-1.4.2）：别人做的工作流只要带 easy "
                    "simpleMath / simpleMathDual 节点，你一加载就可能在"
                    "这台机器上执行 Python 代码。补丁已进上游 main"
                    "（commit f552f40）；截至 2026-12-21 还没有正式版"
                    "包含它。"),
        fix_en=("Update ComfyUI-Easy-Use to current main (git pull in "
                "the node folder, or Manager nightly), restart "
                "ComfyUI, and until then do not load workflows from "
                "people you do not trust."),
        fix_zh=("把 ComfyUI-Easy-Use 更新到最新 main（节点文件夹里 "
                "git pull，或 Manager 里选 nightly），重启 ComfyUI；"
                "在此之前不要加载来历不明的工作流。"),
    )]



# --------------------------------------------------------------------------
# EnvKit project-config check (CVE-2026-156561, read-only, never executes)
# --------------------------------------------------------------------------
# EnvKit before 1.0.13 could run repository-controlled envkit.json
# processes and Composer/npm clone scripts without confirmation,
# including via its MCP clone / apply_project_config actions.
# This check only reads JSON files the user points at and lists the
# commands verbatim (secrets redacted). It does not detect the EnvKit
# app version by itself: pass --envkit-version with the version shown
# in the app. Without it, commands are reported for review (medium);
# with a vulnerable version they are high.

_ENVKIT_FIXED = (1, 0, 13)
_NPM_CLONE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare",
                      "prepublish", "prepack", "postpack")
_COMPOSER_CLONE_SCRIPTS = ("post-root-package-install",
                           "post-create-project-cmd", "pre-install-cmd",
                           "post-install-cmd", "pre-update-cmd",
                           "post-update-cmd", "pre-autoload-dump",
                           "post-autoload-dump")


def _commands_from(value) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        out = []
        for item in value:
            out += _commands_from(item)
        return out
    if isinstance(value, dict):
        out = []
        for key in ("command", "commands", "cmd", "run", "script"):
            if key in value:
                out += _commands_from(value[key])
        return out
    return []


def _envkit_commands(data: dict) -> list[tuple[str, str]]:
    """(where, command) pairs from one parsed envkit.json object."""
    out: list[tuple[str, str]] = []
    processes = data.get("processes")
    if isinstance(processes, list):
        for i, proc in enumerate(processes):
            label = proc.get("label", i) if isinstance(proc, dict) else i
            for cmd in _commands_from(proc):
                out.append((f"processes[{label}]", cmd))
    tasks = data.get("tasks")
    if isinstance(tasks, dict):
        for name, task in tasks.items():
            for cmd in _commands_from(task):
                out.append((f"tasks.{name}", cmd))
    elif isinstance(tasks, list):
        for i, task in enumerate(tasks):
            for cmd in _commands_from(task):
                out.append((f"tasks[{i}]", cmd))
    # blueprint / starter post-create hooks, any nesting level
    def walk(node, trail, depth=0):
        if depth > 32:
            return
        if isinstance(node, dict):
            for key, val in node.items():
                if key.lower() in ("postcreate", "post-create", "post_create"):
                    for cmd in _commands_from(val):
                        out.append((f"{trail}.{key}" if trail else key, cmd))
                else:
                    walk(val, f"{trail}.{key}" if trail else key, depth + 1)
        elif isinstance(node, list):
            for i, val in enumerate(node):
                walk(val, f"{trail}[{i}]", depth + 1)
    walk(data, "")
    return out


def scan_envkit_project(path: str | Path,
                        version: str | None = None) -> list[Finding]:
    """List repo-controlled commands EnvKit could run; never executes."""
    base = Path(path)
    root = base.parent if base.is_file() else base
    parsed_version = _parse_version(version) if version else None
    vulnerable = parsed_version is not None and parsed_version < _ENVKIT_FIXED
    findings: list[Finding] = []
    if version and parsed_version is None:
        findings.append(Finding(
            rule="envkit-version-unparsed", severity="low", category="version",
            service="EnvKit", evidence=f"--envkit-version {version}",
            message_en=(f"Could not parse EnvKit version '{version}'; "
                        "CVE-2026-156561 affects versions before 1.0.13. "
                        "Check the version in the app by hand."),
            message_zh=(f"读不懂 EnvKit 版本 '{version}'；"
                        "CVE-2026-156561 影响 1.0.13 之前的版本。"
                        "请在应用里手动确认版本。"),
            fix_en="Update EnvKit to 1.0.13 or later.",
            fix_zh="把 EnvKit 更新到 1.0.13 或更高版本。"))
    elif vulnerable:
        findings.append(Finding(
            rule="envkit-cve-2026-156561", severity="high", category="version",
            service="EnvKit", evidence=f"EnvKit {version} (< 1.0.13)",
            message_en=(f"EnvKit {version} is affected by CVE-2026-156561 "
                        "(before 1.0.13): cloning or linking a repository "
                        "could run its envkit.json processes and "
                        "Composer/npm clone scripts without confirmation, "
                        "including via the MCP clone / apply_project_config "
                        "actions."),
            message_zh=(f"EnvKit {version} 受 CVE-2026-156561 影响"
                        "（1.0.13 之前）：克隆或 link 一个仓库，可能未经确认"
                        "就执行它 envkit.json 里的 processes、以及 "
                        "Composer/npm clone scripts，包括经 MCP 的 clone / "
                        "apply_project_config 触发。"),
            fix_en=("Update EnvKit to 1.0.13 or later before cloning or "
                    "linking untrusted repositories."),
            fix_zh="克隆或 link 不可信仓库前，先把 EnvKit 更新到 1.0.13 或更高版本。"))

    severity = "high" if vulnerable else "medium"
    targets: list[tuple[Path, str]] = []
    for name in ("envkit.json", "envkit.local.json"):
        targets.append((root / name, "envkit"))
    targets.append((root / "composer.json", "composer"))
    targets.append((root / "package.json", "npm"))
    seen_any = False
    for file_path, kind in targets:
        if not file_path.is_file():
            continue
        seen_any = True
        try:
            data = json.loads(file_path.read_text(errors="replace"))
        except (OSError, ValueError) as exc:
            findings.append(Finding(
                rule="envkit-config-unparsed", severity="low",
                category="config", service="EnvKit",
                evidence=f"{file_path}: {type(exc).__name__}",
                message_en=(f"{file_path.name} could not be parsed as JSON, "
                            "so its commands were not reviewed. Read it by "
                            "hand before letting EnvKit apply it."),
                message_zh=(f"{file_path.name} 不是可解析的 JSON，里面的命令"
                            "没有被审查。让 EnvKit 应用它之前先手动读一遍。")))
            continue
        if not isinstance(data, dict):
            continue
        pairs: list[tuple[str, str]] = []
        if kind == "envkit":
            pairs = _envkit_commands(data)
        else:
            scripts = data.get("scripts")
            wanted = (_COMPOSER_CLONE_SCRIPTS if kind == "composer"
                      else _NPM_CLONE_SCRIPTS)
            if isinstance(scripts, dict):
                for name in wanted:
                    for cmd in _commands_from(scripts.get(name)):
                        pairs.append((f"scripts.{name}", cmd))
        for where, cmd in pairs:
            findings.append(Finding(
                rule="envkit-repo-command", severity=severity,
                category="config", service="EnvKit",
                evidence=f"{file_path.name} {where}: {redact(cmd)}",
                message_en=(f"Repository-controlled command in "
                            f"{file_path.name} ({where}). "
                            + ("EnvKit before 1.0.13 could run this "
                               "without confirmation (CVE-2026-156561)."
                               if vulnerable else
                               "Read it before cloning/linking this "
                               "project in EnvKit or letting an agent "
                               "apply its config via MCP.")),
                message_zh=(f"{file_path.name}（{where}）里有仓库自带命令。"
                            + ("EnvKit 1.0.13 之前可能未经确认就执行它"
                               "（CVE-2026-156561）。" if vulnerable else
                               "在 EnvKit 里克隆/link 这个项目、或让 agent "
                               "经 MCP 应用它的配置之前，先读一遍。")),
                fix_en=("Update EnvKit to 1.0.13+, and only run commands "
                        "you have read and trust."),
                fix_zh="把 EnvKit 更新到 1.0.13+，只运行你读过且信任的命令。"))
    if not seen_any:
        findings.append(Finding(
            rule="envkit-config-not-found", severity="info",
            category="config", service="EnvKit", evidence=str(root),
            message_en=(f"No envkit.json, composer.json or package.json "
                        f"found in {root} — nothing to review. This does "
                        "not check the EnvKit app version; pass "
                        "--envkit-version for that."),
            message_zh=(f"{root} 里没找到 envkit.json、composer.json 或 "
                        "package.json——无可审查。这不检查 EnvKit 应用版本；"
                        "查版本请加 --envkit-version。")))
    return findings



# --------------------------------------------------------------------------
# mcp-memory-service CVE wave check (2026-12-22, read-only)
# --------------------------------------------------------------------------
# VulnCheck published 19 CVE ids on 2026-12-22 (CVE-2026-157275 to
# CVE-2026-157293; CVSS v4.0: 8 critical, 6 high, 5 medium) for flaws
# the maintainer had already disclosed and fixed in earlier releases.
# Fixed versions run 11.8.2-13.6.0 depending on the flaw, so 13.6.0 is
# the safe line for the whole batch (14.0.0 was current on 2026-12-22).
# This check only reads files the user points at: version pins in
# requirements/pyproject/MCP configs, MCP_SSE_HOST / MCP_HTTP_HOST
# binds, and MCP_API_KEY values (compared by hash against the known
# documented default from docker-compose.http.yml, CVE-2026-157278;
# the value itself is never printed or stored here).

_MCP_MEMORY_SAFE = (13, 6, 0)
# SHA-256 of the documented placeholder MCP_API_KEY shipped in
# tools/docker/docker-compose.http.yml before 13.0.0 (CVE-2026-157278).
_MCP_MEMORY_DEFAULT_KEY_SHA256 = (
    "9279d405f60bf61ed86cec977d0b9550ef7e17e7e18b31e2ca8893d6603824e6")
_MCP_MEMORY_PLACEHOLDERS = (
    "change-me", "changeme", "change_me", "your-api-key", "your_api_key",
    "your-key", "placeholder", "example-key", "example_api_key",
    "default-key", "default_api_key", "replace-me", "replace_me",
    "insert-key",
)
_MCP_MEMORY_FILES = (
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "Pipfile", "uv.lock", "poetry.lock", ".mcp.json", "mcp.json",
    "claude_desktop_config.json", "docker-compose.yml",
    "docker-compose.yaml", "docker-compose.http.yml",
    "compose.yml", "compose.yaml", ".env",
)
_MCP_MEMORY_PIN = re.compile(
    r"mcp-memory-service(?:-lite)?\s*(?:\[[\w,\-]+\])?\s*"
    r"(===|==|~=|>=|<=|!=|<|>|@|:)?\s*v?(\d+\.\d+(?:\.\d+)?)?",
    re.IGNORECASE)
_MCP_HOST_LINE = re.compile(
    r"(MCP_SSE_HOST|MCP_HTTP_HOST)\s*[:=]\s*[\"']?([^\s\"',}\]]+)",
    re.IGNORECASE)
_MCP_KEY_LINE = re.compile(
    r"MCP_API_KEY\s*[:=]\s*[\"']?([^\s\"',}\]]+)", re.IGNORECASE)


def _is_loopback_host(value: str) -> bool:
    host = value.strip().strip("[]").split("%")[0].lower()
    if host.count(":") < 2:
        host = host.split(":")[0]
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _shell_default(value: str) -> str:
    """${VAR:-default} / ${VAR-default} -> default; plain value as-is."""
    m = re.match(r"\$\{[^}:]+:?-?=?([^}]*)\}?", value)
    return m.group(1) if m else value


def _mcp_memory_version_finding(version: str, evidence: str) -> Finding:
    return Finding(
        rule="mcp-memory-service-old-version", severity="high",
        category="version", service="mcp-memory-service",
        evidence=evidence,
        message_en=(f"mcp-memory-service {version} is below 13.6.0. "
                    "On 2026-12-22 VulnCheck published 19 CVE ids "
                    "(CVE-2026-157275 to CVE-2026-157293) for flaws "
                    "already fixed in earlier releases; the highest "
                    "fixed version in the batch is 13.6.0. They include "
                    "missing authentication on the SSE/HTTP transports "
                    "when bound off loopback."),
        message_zh=(f"mcp-memory-service {version} 低于 13.6.0。"
                    "2026-12-22 VulnCheck 给一批早已修复的漏洞发了 19 个 "
                    "CVE 编号（CVE-2026-157275 至 CVE-2026-157293），"
                    "这批里最高的修复版是 13.6.0。其中包括 SSE/HTTP "
                    "传输绑到非回环地址时缺鉴权。"),
        fix_en=("Upgrade mcp-memory-service to 13.6.0 or later "
                "(14.0.0 was current on 2026-12-22; note its tool "
                "profile change), keep MCP_SSE_HOST/MCP_HTTP_HOST on "
                "127.0.0.1 unless you need remote access, and review "
                "stored memories if the service was ever exposed."),
        fix_zh=("把 mcp-memory-service 升级到 13.6.0 或更高"
                "（2026-12-22 当前版 14.0.0，注意它改了工具 profile），"
                "MCP_SSE_HOST/MCP_HTTP_HOST 保持 127.0.0.1，除非确实需要"
                "远程访问；如果服务曾经暴露过，审查已存的 memories。"))


def scan_mcp_memory_text(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen_versions: set[str] = set()
    pending_lock_name = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        if re.match(r'name\s*=\s*"mcp-memory-service(?:-lite)?"',
                    stripped, re.IGNORECASE):
            pending_lock_name = True
            continue
        if pending_lock_name:
            vm = re.match(r'version\s*=\s*"(\d+\.\d+\.\d+)"', stripped)
            if vm:
                pending_lock_name = False
                if _parse_version(vm.group(1)) < _MCP_MEMORY_SAFE \
                        and vm.group(1) not in seen_versions:
                    seen_versions.add(vm.group(1))
                    findings.append(_mcp_memory_version_finding(
                        vm.group(1), f"{source}:{lineno}: {redact(line)}"))
                continue
            if stripped.startswith("["):
                pending_lock_name = False
        for m in _MCP_MEMORY_PIN.finditer(line):
            op, version = m.group(1), m.group(2)
            if version:
                parsed = _parse_version(
                    version if version.count('.') == 2 else version + '.0')
                exact = op in ("==", "===", "@", ":", None) or (
                    op == "~=" and version.count(".") == 2)
                if parsed and parsed < _MCP_MEMORY_SAFE and exact:
                    if version not in seen_versions:
                        seen_versions.add(version)
                        findings.append(_mcp_memory_version_finding(
                            version, f"{source}:{lineno}: {redact(line)}"))
                elif parsed and op in ("<", "<=") and parsed <= _MCP_MEMORY_SAFE:
                    findings.append(Finding(
                        rule="mcp-memory-service-old-version",
                        severity="high", category="version",
                        service="mcp-memory-service",
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=(f"This pin caps mcp-memory-service "
                                    f"below the 13.6.0 safe line "
                                    f"({op}{version}); the 2026-12-22 CVE "
                                    "batch (CVE-2026-157275 to "
                                    "CVE-2026-157293) is fixed by 13.6.0."),
                        message_zh=(f"这个版本约束把 mcp-memory-service "
                                    f"卡在 13.6.0 安全线以下（{op}{version}）；"
                                    "2026-12-22 那批 CVE（CVE-2026-157275 至 "
                                    "CVE-2026-157293）到 13.6.0 才全修完。"),
                        fix_en="Allow mcp-memory-service 13.6.0 or later "
                               "and upgrade.",
                        fix_zh="放开到 mcp-memory-service 13.6.0 或更高并升级。"))
            # second specifier on the same line, e.g. >=13.0,<13.6.0
            cap = re.search(r",\s*(<=?)\s*v?(\d+\.\d+(?:\.\d+)?)",
                            line[m.end():])
            if cap:
                cap_v = cap.group(2)
                cap_parsed = _parse_version(
                    cap_v if cap_v.count(".") == 2 else cap_v + ".0")
                if cap_parsed and cap_parsed <= _MCP_MEMORY_SAFE:
                    findings.append(Finding(
                        rule="mcp-memory-service-old-version",
                        severity="high", category="version",
                        service="mcp-memory-service",
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=("This pin caps mcp-memory-service "
                                    "below the 13.6.0 safe line; the "
                                    "2026-12-22 CVE batch "
                                    "(CVE-2026-157275 to CVE-2026-157293) "
                                    "is fixed by 13.6.0."),
                        message_zh=("这个版本约束把 mcp-memory-service 卡在 "
                                    "13.6.0 安全线以下；2026-12-22 那批 CVE"
                                    "（CVE-2026-157275 至 CVE-2026-157293）"
                                    "到 13.6.0 才全修完。"),
                        fix_en="Allow mcp-memory-service 13.6.0 or later "
                               "and upgrade.",
                        fix_zh="放开到 mcp-memory-service 13.6.0 或更高并升级。"))
            if not version and "mcp-memory-service" in line.lower():
                findings.append(Finding(
                    rule="mcp-memory-service-version-unknown",
                    severity="low", category="version",
                    service="mcp-memory-service",
                    evidence=f"{source}:{lineno}: {redact(line)}",
                    message_en=("mcp-memory-service is referenced here "
                                "without a version. Versions below 13.6.0 "
                                "carry flaws from the 2026-12-22 CVE batch "
                                "(CVE-2026-157275 to CVE-2026-157293); "
                                "check the installed version by hand."),
                    message_zh=("这里引用了 mcp-memory-service 但没写版本。"
                                "低于 13.6.0 的版本带 2026-12-22 那批 CVE 的"
                                "漏洞（CVE-2026-157275 至 CVE-2026-157293）；"
                                "请手动确认已装版本。"),
                    fix_en="Pin or upgrade to mcp-memory-service 13.6.0+.",
                    fix_zh="固定或升级到 mcp-memory-service 13.6.0+。"))
                break
        for var, raw in _MCP_HOST_LINE.findall(line):
            value = _shell_default(raw.strip("\"'"))
            if value and not value.startswith("$") \
                    and not _is_loopback_host(value):
                findings.append(Finding(
                    rule="mcp-memory-service-nonloopback-bind",
                    severity="high", category="config",
                    service="mcp-memory-service",
                    evidence=f"{source}:{lineno}: {var}={value}",
                    message_en=(f"{var}={value} binds mcp-memory-service "
                                "beyond loopback. Before 11.11.0 the SSE "
                                "transport had no authentication "
                                "(CVE-2026-157276), and before 11.15.0 "
                                "the streamable HTTP entry point had the "
                                "same gap (CVE-2026-157279): anyone who "
                                "can reach it can read, plant or delete "
                                "memories."),
                    message_zh=(f"{var}={value} 把 mcp-memory-service 绑到了"
                                "回环地址之外。11.11.0 之前 SSE 传输没有鉴权"
                                "（CVE-2026-157276），11.15.0 之前 streamable "
                                "HTTP 入口同样缺鉴权（CVE-2026-157279）："
                                "能连上的人就能读、植入或删除 memories。"),
                    fix_en=("Bind 127.0.0.1, or upgrade to 13.6.0+ and "
                            "put real authentication / a VPN in front "
                            "of any remote bind."),
                    fix_zh=("绑 127.0.0.1；或升级到 13.6.0+，远程绑定前面"
                            "加真正的鉴权/VPN。")))
        for raw in _MCP_KEY_LINE.findall(line):
            value = _shell_default(raw.strip("\"'"))
            if not value or value.startswith("$"):
                continue
            digest = hashlib.sha256(value.encode()).hexdigest()
            if digest == _MCP_MEMORY_DEFAULT_KEY_SHA256:
                findings.append(Finding(
                    rule="mcp-memory-service-default-api-key",
                    severity="critical", category="config",
                    service="mcp-memory-service",
                    evidence=f"{source}:{lineno}: MCP_API_KEY=***redacted***",
                    message_en=("MCP_API_KEY is the documented placeholder "
                                "shipped in docker-compose.http.yml before "
                                "13.0.0 (CVE-2026-157278). Anyone who read "
                                "the project docs knows this key."),
                    message_zh=("MCP_API_KEY 是 13.0.0 之前 "
                                "docker-compose.http.yml 里自带的文档占位值"
                                "（CVE-2026-157278）。看过项目文档的人都知道"
                                "这个 key。"),
                    fix_en=("Generate a fresh random key, rotate it "
                            "everywhere it was used, and review stored "
                            "memories if the HTTP API was reachable."),
                    fix_zh=("生成新的随机 key，在所有用过的地方轮换；"
                            "如果 HTTP API 曾经可达，审查已存的 memories。")))
            elif any(p in value.lower() for p in _MCP_MEMORY_PLACEHOLDERS):
                findings.append(Finding(
                    rule="mcp-memory-service-placeholder-api-key",
                    severity="high", category="config",
                    service="mcp-memory-service",
                    evidence=f"{source}:{lineno}: MCP_API_KEY=***redacted***",
                    message_en=("MCP_API_KEY looks like a placeholder/"
                                "example value, not a real secret "
                                "(value redacted)."),
                    message_zh=("MCP_API_KEY 看起来是占位/示例值，不是真密钥"
                                "（值已脱敏）。"),
                    fix_en="Set a fresh random MCP_API_KEY and rotate "
                           "the placeholder anywhere it was used.",
                    fix_zh="设置新的随机 MCP_API_KEY，并轮换占位值用过的地方。"))
    return findings


def scan_mcp_memory_project(path: str | Path,
                            version: str | None = None) -> list[Finding]:
    """Read-only check of one folder/file for the 2026-12-22 CVE batch."""
    base = Path(path)
    findings: list[Finding] = []
    if version:
        parsed = _parse_version(version)
        if parsed is None:
            findings.append(Finding(
                rule="mcp-memory-service-version-unparsed", severity="low",
                category="version", service="mcp-memory-service",
                evidence=f"--mcp-memory-version {version}",
                message_en=(f"Could not parse mcp-memory-service version "
                            f"'{version}'; the safe line for the "
                            "2026-12-22 CVE batch is 13.6.0."),
                message_zh=(f"读不懂 mcp-memory-service 版本 '{version}'；"
                            "2026-12-22 那批 CVE 的安全线是 13.6.0。"),
                fix_en="Upgrade to 13.6.0 or later.",
                fix_zh="升级到 13.6.0 或更高。"))
        elif parsed < _MCP_MEMORY_SAFE:
            findings.append(_mcp_memory_version_finding(
                version, f"--mcp-memory-version {version}"))
    targets: list[Path] = []
    if base.is_file():
        targets = [base]
    elif base.is_dir():
        targets = [base / name for name in _MCP_MEMORY_FILES]
        targets.append(base / "tools" / "docker" / "docker-compose.http.yml")
        targets += sorted(base.glob("requirements*.txt"))
    seen_any = False
    for file_path in dict.fromkeys(targets):
        if not file_path.is_file():
            continue
        seen_any = True
        findings += scan_mcp_memory_text(
            file_path.read_text(errors="replace"), str(file_path))
    if not seen_any and not version:
        findings.append(Finding(
            rule="mcp-memory-service-config-not-found", severity="info",
            category="config", service="mcp-memory-service",
            evidence=str(base),
            message_en=(f"No requirements/pyproject/MCP config/compose/"
                        f".env file found in {base} — nothing to check. "
                        "This only reads files you point it at; pass "
                        "--mcp-memory-version to check a version."),
            message_zh=(f"{base} 里没找到 requirements/pyproject/MCP 配置/"
                        "compose/.env 文件——无可查。这只读你指定的文件；"
                        "查版本请加 --mcp-memory-version。")))
    return findings


# --------------------------------------------------------------------------
# mcp-shell-server CVE-2026-85735 check (2026-12-22, read-only)
# --------------------------------------------------------------------------
# GHSA-56qh-7rgp-wfgr: before 1.1.2 the Git argument policy rejected
# only selected execution-capable `git -c` config keys, so keys such
# as core.fsmonitor / diff.external let a client that could influence
# shell_execute arguments run arbitrary commands when git was allowed
# via ALLOW_COMMANDS / ALLOW_PATTERNS (CVSS v4 7.7; disclosed and
# fixed 2026-07-18, CVE published 2026-12-11, added to GitHub's
# reviewed advisory database 2026-12-22). Later releases hardened
# more argument paths (e.g. 1.1.12, 1.1.14); 1.1.15 was current on
# PyPI on 2026-12-22, so below-1.1.15 gets an upgrade reminder.
# This check only reads files the user points at. It does not run
# git, does not probe a running server, and a clean result only
# covers the files read -- it is not a guarantee.

_MCP_SHELL_FIXED = (1, 1, 2)
_MCP_SHELL_CURRENT = (1, 1, 15)
_MCP_SHELL_FILES = (
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "Pipfile", "uv.lock", "poetry.lock", ".mcp.json", "mcp.json",
    "claude_desktop_config.json", "docker-compose.yml",
    "docker-compose.yaml", "compose.yml", "compose.yaml", ".env",
)
_MCP_SHELL_PIN = re.compile(
    r"mcp[-_]shell[-_]server\s*(?:\[[\w,\-]+\])?\s*"
    r"(===|==|~=|>=|<=|!=|<|>|@|:)?\s*v?(\d+\.\d+(?:\.\d+)?)?",
    re.IGNORECASE)
_ALLOW_LINE = re.compile(
    r"(ALLOW_COMMANDS|ALLOWED_COMMANDS|ALLOW_PATTERNS)[\"']?\s*[:=]\s*"
    r"[\"']?([^\"'\n}\]]+)", re.IGNORECASE)


def _mcp_shell_version_finding(version: str, evidence: str) -> Finding:
    parsed = _parse_version(
        version if version.count(".") == 2 else version + ".0")
    if parsed and parsed < _MCP_SHELL_FIXED:
        return Finding(
            rule="mcp-shell-server-cve-2026-85735", severity="high",
            category="version", service="mcp-shell-server",
            evidence=evidence,
            message_en=(f"mcp-shell-server {version} is before 1.1.2 "
                        "(CVE-2026-85735 / GHSA-56qh-7rgp-wfgr, CVSS "
                        "v4 7.7). Its Git policy blocked only selected "
                        "execution-capable `git -c` config keys, so "
                        "keys such as core.fsmonitor or diff.external "
                        "could launch arbitrary commands when git was "
                        "allowlisted via ALLOW_COMMANDS/ALLOW_PATTERNS "
                        "and a client could influence shell_execute "
                        "arguments."),
            message_zh=(f"mcp-shell-server {version} 在 1.1.2 之前"
                        "（CVE-2026-85735 / GHSA-56qh-7rgp-wfgr，CVSS "
                        "v4 7.7）。它的 Git 策略只拦了部分可执行命令的 "
                        "`git -c` 配置项；当 git 在 ALLOW_COMMANDS/"
                        "ALLOW_PATTERNS 白名单里、且客户端能影响 "
                        "shell_execute 参数时，core.fsmonitor、"
                        "diff.external 这类配置项就能启动任意命令。"),
            fix_en=("Upgrade mcp-shell-server to 1.1.15 or later "
                    "(1.1.2 fixes this CVE; 1.1.15 was current on "
                    "PyPI on 2026-12-22). Until then, remove git from "
                    "ALLOW_COMMANDS/ALLOW_PATTERNS."),
            fix_zh=("把 mcp-shell-server 升级到 1.1.15 或更高"
                    "（1.1.2 修这个 CVE；2026-12-22 PyPI 当前版 "
                    "1.1.15）。升级前先把 git 从 ALLOW_COMMANDS/"
                    "ALLOW_PATTERNS 里拿掉。"))
    return Finding(
        rule="mcp-shell-server-old-version", severity="low",
        category="version", service="mcp-shell-server",
        evidence=evidence,
        message_en=(f"mcp-shell-server {version} is below 1.1.15 "
                    "(current on PyPI on 2026-12-22). It is past the "
                    "CVE-2026-85735 fix in 1.1.2, but later releases "
                    "hardened more argument paths; upgrade when you "
                    "can."),
        message_zh=(f"mcp-shell-server {version} 低于 1.1.15"
                    "（2026-12-22 PyPI 当前版）。它已过 1.1.2 的 "
                    "CVE-2026-85735 修复，但后续版本又加固了更多参数"
                    "路径；方便时升级。"),
        fix_en="Upgrade mcp-shell-server to 1.1.15 or later.",
        fix_zh="把 mcp-shell-server 升级到 1.1.15 或更高。")


def _git_allowlisted(var: str, value: str) -> bool:
    tokens = [t.strip().strip("\"'") for t in value.split(",")]
    if var.upper() == "ALLOW_PATTERNS":
        for token in tokens:
            if not token or len(token) > 64:
                continue  # cap hostile regex size; command names are short
            try:
                if re.fullmatch(token, "git"):
                    return True
            except re.error:
                if token.lower() == "git":
                    return True
        return False
    return any(t.lower() in ("git", "git.exe") for t in tokens)


def scan_mcp_shell_text(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen_versions: set[str] = set()
    pending_lock_name = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        if re.match(r'name\s*=\s*"mcp-shell-server"',
                    stripped, re.IGNORECASE):
            pending_lock_name = True
            continue
        if pending_lock_name:
            vm = re.match(r'version\s*=\s*"(\d+\.\d+\.\d+)"', stripped)
            if vm:
                pending_lock_name = False
                if vm.group(1) not in seen_versions:
                    seen_versions.add(vm.group(1))
                    parsed = _parse_version(vm.group(1))
                    if parsed and parsed < _MCP_SHELL_CURRENT:
                        findings.append(_mcp_shell_version_finding(
                            vm.group(1),
                            f"{source}:{lineno}: {redact(line)}"))
                continue
            if stripped.startswith("["):
                pending_lock_name = False
        for m in _MCP_SHELL_PIN.finditer(line):
            op, version = m.group(1), m.group(2)
            if version:
                parsed = _parse_version(
                    version if version.count(".") == 2 else version + ".0")
                exact = op in ("==", "===", "@", ":", None) or (
                    op == "~=" and version.count(".") == 2)
                if parsed and parsed < _MCP_SHELL_CURRENT and exact:
                    if version not in seen_versions:
                        seen_versions.add(version)
                        findings.append(_mcp_shell_version_finding(
                            version, f"{source}:{lineno}: {redact(line)}"))
                elif parsed and op in ("<", "<=") \
                        and parsed <= _MCP_SHELL_FIXED:
                    findings.append(Finding(
                        rule="mcp-shell-server-cve-2026-85735",
                        severity="high", category="version",
                        service="mcp-shell-server",
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=(f"This pin caps mcp-shell-server "
                                    f"at or below the 1.1.2 fix "
                                    f"({op}{version}); CVE-2026-85735 "
                                    "lets allowlisted git run arbitrary "
                                    "commands via unfiltered `git -c` "
                                    "config keys before 1.1.2."),
                        message_zh=(f"这个版本约束把 mcp-shell-server "
                                    f"卡在 1.1.2 修复版或以下"
                                    f"（{op}{version}）；CVE-2026-85735 "
                                    "让白名单里的 git 在 1.1.2 之前能用"
                                    "未过滤的 `git -c` 配置项执行任意命令。"),
                        fix_en=("Allow mcp-shell-server 1.1.15 or later "
                                "and upgrade."),
                        fix_zh="放开到 mcp-shell-server 1.1.15 或更高并升级。"))
            cap = re.search(r",\s*(<=?)\s*v?(\d+\.\d+(?:\.\d+)?)",
                            line[m.end():])
            if cap:
                cap_v = cap.group(2)
                cap_parsed = _parse_version(
                    cap_v if cap_v.count(".") == 2 else cap_v + ".0")
                if cap_parsed and cap_parsed <= _MCP_SHELL_FIXED:
                    findings.append(Finding(
                        rule="mcp-shell-server-cve-2026-85735",
                        severity="high", category="version",
                        service="mcp-shell-server",
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=("This pin caps mcp-shell-server at "
                                    "or below the 1.1.2 fix; "
                                    "CVE-2026-85735 lets allowlisted "
                                    "git run arbitrary commands via "
                                    "unfiltered `git -c` config keys "
                                    "before 1.1.2."),
                        message_zh=("这个版本约束把 mcp-shell-server 卡在 "
                                    "1.1.2 修复版或以下；CVE-2026-85735 "
                                    "让白名单里的 git 在 1.1.2 之前能用"
                                    "未过滤的 `git -c` 配置项执行任意命令。"),
                        fix_en=("Allow mcp-shell-server 1.1.15 or later "
                                "and upgrade."),
                        fix_zh="放开到 mcp-shell-server 1.1.15 或更高并升级。"))
            if not version and ("mcp-shell-server" in line.lower()
                                or "mcp_shell_server" in line.lower()):
                findings.append(Finding(
                    rule="mcp-shell-server-version-unknown",
                    severity="low", category="version",
                    service="mcp-shell-server",
                    evidence=f"{source}:{lineno}: {redact(line)}",
                    message_en=("mcp-shell-server is referenced here "
                                "without a version. Before 1.1.2, "
                                "allowlisted git could run arbitrary "
                                "commands via unfiltered `git -c` "
                                "config keys (CVE-2026-85735); check "
                                "the installed version by hand."),
                    message_zh=("这里引用了 mcp-shell-server 但没写版本。"
                                "1.1.2 之前，白名单里的 git 能用未过滤的 "
                                "`git -c` 配置项执行任意命令"
                                "（CVE-2026-85735）；请手动确认已装版本。"),
                    fix_en="Pin or upgrade to mcp-shell-server 1.1.15+.",
                    fix_zh="固定或升级到 mcp-shell-server 1.1.15+。"))
                break
        for var, value in _ALLOW_LINE.findall(line):
            if _git_allowlisted(var, _shell_default(value.strip())):
                findings.append(Finding(
                    rule="mcp-shell-server-git-allowlisted",
                    severity="medium", category="config",
                    service="mcp-shell-server",
                    evidence=f"{source}:{lineno}: {var} includes git",
                    message_en=(f"{var} allowlists git for "
                                "mcp-shell-server. Allowlisting a "
                                "command is authority delegation, not "
                                "a sandbox; before 1.1.2 this exact "
                                "setup was exploitable via unfiltered "
                                "`git -c` config keys "
                                "(CVE-2026-85735)."),
                    message_zh=(f"{var} 把 git 放进了 mcp-shell-server "
                                "白名单。白名单是授权委托、不是沙箱；"
                                "1.1.2 之前正是这个配置能被未过滤的 "
                                "`git -c` 配置项利用（CVE-2026-85735）。"),
                    fix_en=("Keep mcp-shell-server at 1.1.15 or later, "
                            "and drop git from the allowlist if the "
                            "agent does not need it."),
                    fix_zh=("mcp-shell-server 保持 1.1.15 或更高；"
                            "agent 不需要 git 就把它从白名单拿掉。")))
    return findings


def scan_mcp_shell_project(path: str | Path,
                           version: str | None = None) -> list[Finding]:
    """Read-only check of one folder/file for CVE-2026-85735."""
    base = Path(path)
    findings: list[Finding] = []
    if version:
        parsed = _parse_version(version)
        if parsed is None:
            findings.append(Finding(
                rule="mcp-shell-server-version-unparsed", severity="low",
                category="version", service="mcp-shell-server",
                evidence=f"--mcp-shell-version {version}",
                message_en=(f"Could not parse mcp-shell-server version "
                            f"'{version}'; CVE-2026-85735 is fixed in "
                            "1.1.2 and 1.1.15 was current on "
                            "2026-12-22."),
                message_zh=(f"读不懂 mcp-shell-server 版本 '{version}'；"
                            "CVE-2026-85735 在 1.1.2 修复，2026-12-22 "
                            "当前版 1.1.15。"),
                fix_en="Upgrade to 1.1.15 or later.",
                fix_zh="升级到 1.1.15 或更高。"))
        elif parsed < _MCP_SHELL_CURRENT:
            findings.append(_mcp_shell_version_finding(
                version, f"--mcp-shell-version {version}"))
    targets: list[Path] = []
    if base.is_file():
        targets = [base]
    elif base.is_dir():
        targets = [base / name for name in _MCP_SHELL_FILES]
        targets += sorted(base.glob("requirements*.txt"))
    seen_any = False
    for file_path in dict.fromkeys(targets):
        if not file_path.is_file():
            continue
        seen_any = True
        findings += scan_mcp_shell_text(
            file_path.read_text(errors="replace"), str(file_path))
    if not seen_any and not version:
        findings.append(Finding(
            rule="mcp-shell-server-config-not-found", severity="info",
            category="config", service="mcp-shell-server",
            evidence=str(base),
            message_en=(f"No requirements/pyproject/MCP config/compose/"
                        f".env file found in {base} — nothing to check. "
                        "This only reads files you point it at; pass "
                        "--mcp-shell-version to check a version."),
            message_zh=(f"{base} 里没找到 requirements/pyproject/MCP 配置/"
                        "compose/.env 文件——无可查。这只读你指定的文件；"
                        "查版本请加 --mcp-shell-version。")))
    return findings



# --------------------------------------------------------------------------
# FastMCP 2026-12-22 advisories check (read-only)
# --------------------------------------------------------------------------
# Five GHSA published 2026-12-22, fixed 3.4.17 / 4.2.11 (PyPI current
# 4.2.11 for fastmcp/fastmcp-slim/fastmcp-tasks on 2026-12-23).
# Lead GHSA-c2xp-w798-5c6j CVSS 3.1 8.8: malicious MCP server ->
# client code execution; fastmcp >=2.10.0 <3.4.17 / >=4.0.0a1 <4.2.11,
# fastmcp-slim >=3.3.0b1 <3.4.17 / >=4.0.0a1 <4.2.11. Highs:
# GHSA-6hqr-xhrp-282v session data (4.1.2-<4.2.11), GHSA-rr78-9cpj-xghq
# background-task auth (fastmcp-tasks 4.0.0a1-<4.2.11; fastmcp/slim
# 3.0.0/3.3.0b1-<3.4.17). No patched 2.x release. Reads files only.

_FASTMCP_FILES = _MCP_SHELL_FILES
_FASTMCP_PIN = re.compile(
    r"(fastmcp(?:[-_](?:slim|tasks))?)\s*(?:\[[\w,\-]+\])?\s*"
    r"(===|==|~=|>=|<=|!=|<|>|@|:)?\s*v?"
    r"(\d+\.\d+(?:\.\d+)?(?:a|b|rc)?\d*)?",
    re.IGNORECASE)


def _parse_pre_version(text):
    m = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?(a|b|rc)?(\d*)"
                     r"(?:\.post\d+|\.dev\d+|\+[\w.]+)?", text.strip(), re.I)
    if not m:
        return None
    stage = {"a": 0, "b": 1, "rc": 2, None: 3}[(m.group(4) or "").lower() or None]
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0),
            stage, int(m.group(5) or 0))


def _fastmcp_finding(pkg, version, evidence):
    v = _parse_pre_version(version)
    if v is None:
        return None
    if v[0] == 2:
        sev, why_en, why_zh = "high", "the 2.x line got no patched release", "2.x 线没有补丁版"
    elif v[0] == 3 and v < (3, 4, 17, 3, 0):
        sev, why_en, why_zh = "high", "below the 3.4.17 fix", "低于 3.4.17 修复版"
    elif v[0] == 4 and v < (4, 2, 11, 3, 0):
        sev, why_en, why_zh = "high", "below the 4.2.11 fix", "低于 4.2.11 修复版"
    elif v[0] < 2:
        sev, why_en, why_zh = "low", "older than the advisory ranges; check by hand", "早于公告范围，请手动确认"
    else:
        return None
    return Finding(
        rule="fastmcp-2026-12-22-advisories", severity=sev,
        category="version", service=pkg, evidence=evidence,
        message_en=(f"{pkg} {version} is {why_en} for the 2026-12-22 "
                    "FastMCP advisories (lead GHSA-c2xp-w798-5c6j, CVSS "
                    "3.1 8.8: a malicious MCP server could make the "
                    "client execute code; plus session-data and "
                    "background-task authorization highs)."),
        message_zh=(f"{pkg} {version} {why_zh}（2026-12-22 FastMCP "
                    "公告；最重 GHSA-c2xp-w798-5c6j，CVSS 3.1 8.8："
                    "恶意 MCP 服务器能让客户端执行代码；另有会话数据、"
                    "后台任务鉴权两条 High）。"),
        fix_en=("Upgrade fastmcp, fastmcp-slim and fastmcp-tasks "
                "together to 4.2.11 or later (3.x line: 3.4.17 or "
                "later). 2.x users must move lines; do not connect "
                "an unpatched client to untrusted MCP servers."),
        fix_zh=("fastmcp、fastmcp-slim、fastmcp-tasks 一起升级到 "
                "4.2.11 或更高（3.x 线 3.4.17 或更高）。2.x 必须换线；"
                "未打补丁的客户端不要连不可信 MCP 服务器。"))


def scan_fastmcp_text(text, source):
    findings, seen, pending = [], set(), None
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        im = re.search(r'name\s*=\s*"(fastmcp(?:-(?:slim|tasks))?)"[^\n]*?version\s*=\s*"([\d.]+(?:a|b|rc)?\d*)"', stripped, re.I)
        if im:
            f = _fastmcp_finding(im.group(1).lower(), im.group(2),
                                 f"{source}:{lineno}: {redact(line)}")
            if f:
                findings.append(f)
            continue
        nm = re.match(r'name\s*=\s*"(fastmcp(?:-(?:slim|tasks))?)"', stripped, re.I)
        if nm:
            pending = nm.group(1).lower(); continue
        if pending:
            vm = re.match(r'version\s*=\s*"([\d.]+(?:a|b|rc)?\d*)"', stripped)
            if vm:
                f = _fastmcp_finding(pending, vm.group(1), f"{source}:{lineno}: {redact(line)}")
                if f and (pending, vm.group(1)) not in seen:
                    seen.add((pending, vm.group(1))); findings.append(f)
                pending = None; continue
            if stripped.startswith("["):
                pending = None
        for m in _FASTMCP_PIN.finditer(line):
            pkg = m.group(1).lower().replace("_", "-")
            op, version = m.group(2), m.group(3)
            if version and op in ("==", "===", "@", ":", None, "~="):
                f = _fastmcp_finding(pkg, version, f"{source}:{lineno}: {redact(line)}")
                if f and (pkg, version) not in seen:
                    seen.add((pkg, version)); findings.append(f)
            for cap in re.finditer(
                    r",\s*(<=?)\s*v?(\d+\.\d+(?:\.\d+)?(?:a|b|rc)?\d*)",
                    line[m.end():]):
                if op in ("<", "<="):
                    break
                cv = _parse_pre_version(cap.group(2))
                floor = (4, 2, 11, 3, 0) if cv and cv[0] >= 4 else (3, 4, 17, 3, 0)
                capped = cv and (cv <= floor if cap.group(1) == "<"
                                 else cv < floor)
                if capped:
                    findings.append(Finding(
                        rule="fastmcp-2026-12-22-advisories", severity="high",
                        category="version", service=pkg,
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=f"This pin caps {pkg} at/below the 2026-12-22 fix ({cap.group(1)}{cap.group(2)}).",
                        message_zh=f"这个约束把 {pkg} 卡在 2026-12-22 修复版或以下（{cap.group(1)}{cap.group(2)}）。",
                        fix_en="Allow 4.2.11+ (3.x: 3.4.17+) for fastmcp/fastmcp-slim/fastmcp-tasks and upgrade.",
                        fix_zh="放开到 4.2.11+（3.x：3.4.17+），三包一起升级。"))
            if version and op in ("<", "<="):
                v = _parse_pre_version(version)
                floor = (4, 2, 11, 3, 0) if v and v[0] >= 4 else (3, 4, 17, 3, 0)
                capped = v and (v <= floor if op == "<" else v < floor)
                if capped:
                    findings.append(Finding(
                        rule="fastmcp-2026-12-22-advisories", severity="high",
                        category="version", service=pkg,
                        evidence=f"{source}:{lineno}: {redact(line)}",
                        message_en=f"This pin caps {pkg} at/below the 2026-12-22 fix ({op}{version}).",
                        message_zh=f"这个约束把 {pkg} 卡在 2026-12-22 修复版或以下（{op}{version}）。",
                        fix_en="Allow 4.2.11+ (3.x: 3.4.17+) for fastmcp/fastmcp-slim/fastmcp-tasks and upgrade.",
                        fix_zh="放开到 4.2.11+（3.x：3.4.17+），三包一起升级。"))
            if not version:
                findings.append(Finding(
                    rule="fastmcp-version-unknown", severity="low",
                    category="version", service=pkg,
                    evidence=f"{source}:{lineno}: {redact(line)}",
                    message_en=f"{pkg} referenced without a version; check it is 4.2.11+ (3.x: 3.4.17+), never 2.x.",
                    message_zh=f"{pkg} 没写版本；确认是 4.2.11+（3.x：3.4.17+），不要停在 2.x。",
                    fix_en="Pin fastmcp/fastmcp-slim/fastmcp-tasks to 4.2.11+.",
                    fix_zh="把 fastmcp/fastmcp-slim/fastmcp-tasks 固定到 4.2.11+。"))
                break
    return findings


def scan_fastmcp_project(path, version=None):
    base, findings = Path(path), []
    if version:
        f = _fastmcp_finding("fastmcp", version, f"--fastmcp-version {version}")
        if _parse_pre_version(version) is None:
            findings.append(Finding(
                rule="fastmcp-version-unparsed", severity="low", category="version",
                service="fastmcp", evidence=f"--fastmcp-version {version}",
                message_en=f"Could not parse fastmcp version '{version}'; safe lines are 3.4.17+ / 4.2.11+.",
                message_zh=f"读不懂 fastmcp 版本 '{version}'；安全线 3.4.17+ / 4.2.11+。",
                fix_en="Upgrade to 4.2.11 or later.", fix_zh="升级到 4.2.11 或更高。"))
        elif f:
            findings.append(f)
    targets = [base] if base.is_file() else \
        [base / n for n in _FASTMCP_FILES] + sorted(base.glob("requirements*.txt")) if base.is_dir() else []
    seen_any = False
    for fp in dict.fromkeys(targets):
        if fp.is_file():
            seen_any = True
            findings += scan_fastmcp_text(fp.read_text(errors="replace"), str(fp))
    if not seen_any and not version:
        findings.append(Finding(
            rule="fastmcp-config-not-found", severity="info", category="config",
            service="fastmcp", evidence=str(base),
            message_en=f"No requirements/pyproject/MCP config/compose/.env file in {base} — nothing to check. Pass --fastmcp-version to check a version.",
            message_zh=f"{base} 里没找到可查文件——无可查。查版本请加 --fastmcp-version。"))
    return findings


# --------------------------------------------------------------------------
# llama.cpp ggml-rpc CVE-2026-158483 check (read-only, no probing)
# --------------------------------------------------------------------------
# Published 2026-12-23, CVSS v3.1 8.6 / v4 8.8: llama.cpp through
# b13638, rpc_server::deserialize_tensor() heap OOB read/write via
# undersized nb[0] strides, unauthenticated. No fixed version in the
# CVE record, no KEV/public exploit in sources read 2026-12-23.
# Distinct from CVE-2026-155920. This check never connects to an RPC
# server: it reads files you point at, a build number you pass, and
# (in the main scan) the local listening-socket table for port 50052.

_GGML_RPC_AFFECTED_BUILD = 13638
_GGML_RPC_LINE = re.compile(
    r"(ggml[-_]?rpc[-_]?server|(?<![a-z])rpc[-_]?server|GGML_RPC|--rpc\b)", re.I)
_GGML_RPC_BIND = re.compile(
    r"(0\.0\.0\.0|::|\[::\]|\d{1,3}(?:\.\d{1,3}){3})(?:\s*[: ]\s*|\s+-\w+\s+)(50052|\d{2,5})")


def _ggml_rpc_build_finding(build, evidence):
    return Finding(
        rule="ggml-rpc-cve-2026-158483", severity="high", category="version",
        service="llama.cpp ggml-rpc-server", evidence=evidence,
        message_en=(f"llama.cpp build b{build} is at/below b13638 "
                    "(CVE-2026-158483, CVSS v3.1 8.6): ggml-rpc "
                    "deserialize_tensor heap out-of-bounds read/write, "
                    "unauthenticated. No fixed version was listed in "
                    "the CVE record on 2026-12-23."),
        message_zh=(f"llama.cpp build b{build} 在 b13638 或以下"
                    "（CVE-2026-158483，CVSS v3.1 8.6）：ggml-rpc "
                    "deserialize_tensor 堆越界读写、无鉴权。2026-12-23 "
                    "CVE 记录里还没有修复版。"),
        fix_en=("Do not expose ggml-rpc-server beyond trusted hosts: "
                "bind loopback or a private VPN/firewall allowlist, "
                "and upgrade once a fixed build is confirmed."),
        fix_zh=("不要把 ggml-rpc-server 暴露给不可信主机：只绑回环，"
                "或放 VPN/防火墙白名单后面；修复版确认后升级。"))


def scan_ggml_rpc_text(text, source):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not _GGML_RPC_LINE.search(line):
            continue
        bm = re.search(r"(?:\bb|build[:= ]+|LLAMA_BUILD=)(\d{4,6})\b", line, re.I)
        if bm and int(bm.group(1)) <= _GGML_RPC_AFFECTED_BUILD:
            findings.append(_ggml_rpc_build_finding(int(bm.group(1)), f"{source}:{lineno}: {redact(line)}"))
        for host, port in _GGML_RPC_BIND.findall(line):
            if not (host.startswith("127.") or host in ("::1", "[::1]", "localhost")):
                findings.append(Finding(
                    rule="ggml-rpc-exposed-bind", severity="high",
                    category="config", service="llama.cpp ggml-rpc-server",
                    evidence=f"{source}:{lineno}: bind {host}:{port}",
                    message_en=(f"ggml-rpc appears bound to {host}:{port}, "
                                "beyond loopback. The RPC server has no "
                                "authentication and CVE-2026-158483 "
                                "(through b13638) is unauthenticated "
                                "heap corruption/crash."),
                    message_zh=(f"ggml-rpc 看起来绑在 {host}:{port}，超出"
                                "回环。RPC 服务器无鉴权，CVE-2026-158483"
                                "（至 b13638）是未授权堆损坏/崩溃。"),
                    fix_en="Bind 127.0.0.1 only, or restrict to trusted hosts via VPN/firewall.",
                    fix_zh="只绑 127.0.0.1，或用 VPN/防火墙只放可信主机。"))
                break
        else:
            if not bm:
                findings.append(Finding(
                    rule="ggml-rpc-present", severity="medium",
                    category="config", service="llama.cpp ggml-rpc-server",
                    evidence=f"{source}:{lineno}: {redact(line)}",
                    message_en=("ggml-rpc-server is referenced here. It is "
                                "unauthenticated by design; keep it on "
                                "loopback/trusted hosts only and check "
                                "the build (CVE-2026-158483 through b13638)."),
                    message_zh=("这里引用了 ggml-rpc-server。它本身无鉴权；"
                                "只放回环/可信主机，并确认 build"
                                "（CVE-2026-158483 至 b13638）。"),
                    fix_en="Bind loopback/trusted only; pass --ggml-rpc-build to check the build.",
                    fix_zh="只绑回环/可信主机；用 --ggml-rpc-build 查 build。"))
    return findings


def scan_ggml_rpc_project(path, build=None):
    base, findings = Path(path), []
    if build:
        m = re.search(r"(\d{4,6})", str(build))
        if not m:
            findings.append(Finding(
                rule="ggml-rpc-build-unparsed", severity="low", category="version",
                service="llama.cpp ggml-rpc-server", evidence=f"--ggml-rpc-build {build}",
                message_en=f"Could not parse llama.cpp build '{build}'; CVE-2026-158483 affects through b13638.",
                message_zh=f"读不懂 llama.cpp build '{build}'；CVE-2026-158483 影响至 b13638。",
                fix_en="Check `llama-server --version` output build number.",
                fix_zh="看 `llama-server --version` 的 build 号。"))
        elif int(m.group(1)) <= _GGML_RPC_AFFECTED_BUILD:
            findings.append(_ggml_rpc_build_finding(int(m.group(1)), f"--ggml-rpc-build {build}"))
    targets = [base] if base.is_file() else \
        [base / n for n in _MCP_SHELL_FILES] + sorted(base.glob("*.sh")) + sorted(base.glob("*.bat")) + sorted(base.glob("*.ps1")) if base.is_dir() else []
    seen_any = False
    for fp in dict.fromkeys(targets):
        if fp.is_file():
            seen_any = True
            findings += scan_ggml_rpc_text(fp.read_text(errors="replace"), str(fp))
    if not seen_any and not build:
        findings.append(Finding(
            rule="ggml-rpc-config-not-found", severity="info", category="config",
            service="llama.cpp ggml-rpc-server", evidence=str(base),
            message_en=f"No config/script file in {base} — nothing to check. This never connects to an RPC server; pass --ggml-rpc-build to check a build.",
            message_zh=f"{base} 里没找到可查文件——无可查。本检查绝不连接 RPC 服务器；查 build 请加 --ggml-rpc-build。"))
    return findings


# Open WebUI CVE-2026-154786 + CVE-2026-154691 check (read-only)
# --------------------------------------------------------------------------
# CVE-2026-154786 (GHSA-p369-m483-pcw7, CVSS v3.1 9.6, CWE-22):
# Open WebUI >=0.13.0 <0.13.5, only when Tool Servers are enabled
# (ENABLE_TOOL_SERVERS defaults true when plugins are enabled) AND
# an administrator configured a terminal-server connection the user
# can access. A page previewed in the Browser tab escapes the
# preview path (parent segments cancel the fixed prefix) and calls
# non-admin terminal APIs with the connection key: file read/write/
# delete and command execution as the terminal service account.
# The preview token has no expiry; it survives preview closure,
# sign-out and restart until connection access is revoked. A
# default install has no terminal connection and is not affected.
# Fixed in 0.13.5 (released 2026-11-25; advisory 2026-12-17).
# CVE-2026-154691 (GHSA-67rj-44q7-wxp2, CVSS v3.1 8.1, CWE-79):
# Open WebUI >=0.6.16 <0.12.4; the chat Input Variables form assigns
# arbitrary prompt-variable properties to form inputs, so a crafted
# chat link / shared prompt runs script in a signed-in user's
# session and can read the session token (an admin token means full
# instance control). Fixed in 0.12.4. Note the ranges do not touch:
# 0.12.4-0.12.x is in neither range, and >=0.13.5 is fixed for
# both -- a naive "below latest" check would misjudge both ends.
# This is a pinned-version check, not a zero-day: no CISA KEV
# listing and no confirmed in-the-wild exploitation in the sources
# checked 2026-12-24. Other December 2026 Open WebUI advisories
# were fixed in 0.14.1, so prefer the latest supported release
# over stopping at 0.13.5. This check reads only files you point
# at: version pins (compose image tag, pip pin, dist-info
# METADATA), whether ENABLE_TOOL_SERVERS is explicitly set, and
# whether terminal/tool-server connection config keys are present
# (presence and file:line only -- key/token/URL values are never
# read into the report). It cannot see connections configured in
# the Open WebUI database/UI.

_OPEN_WEBUI_FILES = (
    "docker-compose.yml", "docker-compose.yaml", "compose.yml",
    "compose.yaml", ".env", "requirements.txt", "pyproject.toml",
    "Pipfile", "package.json", "METADATA",
)
_OWUI_IMAGE = re.compile(
    r"(?<![\w.-])(?:ghcr\.io/)?open-?webui/open-?webui"
    r"(?::v?(\d+\.\d+\.\d+)|:(latest|main|dev|stable)\b)?"
    r"(?=[\s\"'@]|$)", re.IGNORECASE)
_OWUI_PIN = re.compile(
    r"(?<![\w-])open[-_]webui(?![\w-])\s*(?:===|==|~=|@)\s*"
    r"[\"']?v?(\d+\.\d+\.\d+)", re.IGNORECASE)
_OWUI_KV = re.compile(
    r"(?<![\w-])open-webui[\"']?\s*[:=]\s*[\"'][\^~>=< ]*v?"
    r"(\d+\.\d+\.\d+)", re.IGNORECASE)
_OWUI_BARE = re.compile(
    r"^\s*open[-_]webui(?:\[[^\]]*\])?\s*(?:#.*)?$", re.IGNORECASE)
_OWUI_DISTINFO = re.compile(
    r"open[-_]webui[-_](\d+\.\d+\.\d+)\.dist-info", re.IGNORECASE)
_OWUI_TOOL_SERVERS = re.compile(
    r"\bENABLE_TOOL_SERVERS\b[\"']?\s*[:=]\s*[\"']?"
    r"(true|false|1|0|yes|no)\b", re.IGNORECASE)
_OWUI_TERMINAL_KEYS = re.compile(
    r"\b(?:TERMINAL_SERVER_CONNECTIONS|TOOL_SERVER_CONNECTIONS|"
    r"terminal_server_connections|tool_server_connections|"
    r"terminalServers|terminal_servers)\b"
    r"|\b(?:TERMINAL|OPEN_TERMINAL)_[A-Z0-9_]*"
    r"(?:URL|KEY|TOKEN|CONNECTION)[A-Z0-9_]*\b")
_OWUI_OPEN_TERMINAL = re.compile(
    r"(?<![\w-])open-terminal(?![\w-])", re.IGNORECASE)


def _owui_cve_154691(v: tuple[int, int, int]) -> bool:
    return (0, 6, 16) <= v < (0, 12, 4)


def _owui_cve_154786(v: tuple[int, int, int]) -> bool:
    return (0, 13, 0) <= v < (0, 13, 5)


def _owui_signals(text, source):
    """Version pins + config presence from one file's text.

    Values of connection keys/tokens/URLs are never captured --
    only that a key is present, and where.
    """
    versions, unpinned = [], []
    tool_servers = None        # True / False / None (not set in file)
    tool_servers_evidence = ""
    terminal_locations = []
    lines = text.splitlines()
    # pip metadata / `pip show` output: Name + Version header pair.
    if re.search(r"^Name:\s*open[-_]webui\s*$", text,
                 re.IGNORECASE | re.MULTILINE):
        m = re.search(r"^Version:\s*v?(\d+\.\d+\.\d+)", text,
                      re.IGNORECASE | re.MULTILINE)
        if m:
            versions.append((m.group(1),
                             f"{source}: open-webui {m.group(1)} "
                             "(pip metadata)"))
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        for m in _OWUI_IMAGE.finditer(line):
            if m.group(1):
                versions.append((m.group(1),
                                 f"{source}:{lineno}: open-webui "
                                 f"{m.group(1)} (image tag)"))
            else:
                unpinned.append(f"{source}:{lineno}: open-webui "
                                "image (unpinned tag)")
        for pattern in (_OWUI_PIN, _OWUI_KV):
            for m in pattern.finditer(line):
                versions.append((m.group(1),
                                 f"{source}:{lineno}: open-webui "
                                 f"{m.group(1)}"))
        if _OWUI_BARE.match(line):
            unpinned.append(f"{source}:{lineno}: open-webui "
                            "(unpinned requirement)")
        m = _OWUI_TOOL_SERVERS.search(line)
        if m:
            tool_servers = m.group(1).lower() in ("true", "1", "yes")
            tool_servers_evidence = (
                f"{source}:{lineno}: ENABLE_TOOL_SERVERS is set to "
                f"{'true' if tool_servers else 'false'}")
        if _OWUI_TERMINAL_KEYS.search(line) or \
                _OWUI_OPEN_TERMINAL.search(line):
            terminal_locations.append(f"{source}:{lineno}")
    return {
        "versions": versions, "unpinned": unpinned,
        "tool_servers": tool_servers,
        "tool_servers_evidence": tool_servers_evidence,
        "terminal_locations": terminal_locations,
    }


def _owui_findings(signals_list, explicit_version=None):
    versions, unpinned = [], []
    tool_servers, tool_servers_evidence = None, ""
    terminal_locations = []
    if explicit_version:
        versions.append((explicit_version,
                         f"--open-webui-version {explicit_version}"))
    for s in signals_list:
        versions += s["versions"]
        unpinned += s["unpinned"]
        if s["tool_servers"] is not None:
            tool_servers = s["tool_servers"]
            tool_servers_evidence = s["tool_servers_evidence"]
        terminal_locations += s["terminal_locations"]
    terminal_present = bool(terminal_locations)
    findings, seen_versions = [], set()
    for version, evidence in versions:
        if version in seen_versions:
            continue
        seen_versions.add(version)
        v = _parse_version(version)
        if v is None:
            continue
        if _owui_cve_154691(v):
            findings.append(Finding(
                rule="open-webui-cve-2026-154691", severity="high",
                category="version", service="Open WebUI",
                evidence=evidence,
                message_en=(
                    f"Open WebUI {version} is in the affected range "
                    "for CVE-2026-154691 (GHSA-67rj-44q7-wxp2, CVSS "
                    "v3.1 8.1): >=0.6.16 <0.12.4. The chat Input "
                    "Variables form assigns arbitrary prompt-variable "
                    "properties to form inputs, so a crafted chat "
                    "link or shared prompt runs script in a signed-in "
                    "user's session and can read the session token; "
                    "an admin token means full instance control. No "
                    "attacker account is needed for the link vector, "
                    "but a signed-in victim must open it."),
                message_zh=(
                    f"Open WebUI {version} 落在 CVE-2026-154691"
                    "（GHSA-67rj-44q7-wxp2，CVSS v3.1 8.1）的受影响"
                    "范围内：>=0.6.16 <0.12.4。聊天 Input Variables "
                    "表单会把任意 prompt 变量属性赋给表单控件，特制"
                    "聊天链接或共享 prompt 能在已登录用户会话里执行"
                    "脚本并读走 session token；管理员 token 等于整个"
                    "实例被接管。链接向量不需要攻击者账号，但需要"
                    "已登录的受害者点开。"),
                fix_en=(
                    "Upgrade Open WebUI to 0.12.4 or later -- "
                    "preferably the latest supported release, since "
                    "other December 2026 advisories were fixed in "
                    "0.14.1. Until upgraded, warn users not to open "
                    "untrusted chat links or shared prompts while "
                    "signed in; if someone did, invalidate their "
                    "sessions (sign out everywhere / rotate the "
                    "secret key) and review admin activity."),
                fix_zh=(
                    "把 Open WebUI 升级到 0.12.4 或更高——最好直接"
                    "升到最新受支持版，2026 年 12 月的其他公告在 "
                    "0.14.1 才修完。升级前提醒用户不要在登录状态下"
                    "打开不可信的聊天链接或共享 prompt；若有人点过，"
                    "失效其会话（全设备登出/轮换 secret key）并复查"
                    "管理员活动。")))
        if _owui_cve_154786(v):
            if tool_servers is False:
                severity = "low"
                condition_en = (
                    "ENABLE_TOOL_SERVERS=false is set in the files "
                    "checked, which blocks the escape while it stays "
                    "off; the version itself is still affected.")
                condition_zh = (
                    "所查文件里设了 ENABLE_TOOL_SERVERS=false，"
                    "关着期间能挡住这次逃逸；但版本本身仍受影响。")
            elif terminal_present:
                severity = "critical"
                condition_en = (
                    "Terminal/tool-server connection config is "
                    "present in the files checked (presence only; "
                    "values were not read), so the preconditions "
                    "look met: if a user with access to that "
                    "connection previews attacker-controlled content "
                    "in the Browser tab, the page can reach the "
                    "terminal API with the connection key.")
                condition_zh = (
                    "所查文件里存在终端/tool-server 连接配置"
                    "（只报存在，值没有读），前提看起来齐了：只要"
                    "有该连接访问权的用户在 Browser 标签页预览攻击者"
                    "控制的页面，页面就能用连接密钥调终端 API。")
            else:
                severity = "high"
                condition_en = (
                    "This needs Tool Servers enabled (the default "
                    "when plugins are enabled) AND an "
                    "administrator-configured terminal-server "
                    "connection the user can access; a default "
                    "install has no such connection and is not "
                    "affected. This check cannot see connections "
                    "configured in the Open WebUI UI/database -- "
                    "verify in Settings before ruling it out.")
                condition_zh = (
                    "触发需要 Tool Servers 开启（插件开启时默认开）"
                    "且管理员配了用户能访问的终端服务器连接；默认"
                    "安装没有这种连接，不受影响。本检查看不到在 "
                    "Open WebUI 界面/数据库里配的连接——排除前先去"
                    "设置里核对。")
            findings.append(Finding(
                rule="open-webui-cve-2026-154786", severity=severity,
                category="version", service="Open WebUI",
                evidence=evidence,
                message_en=(
                    f"Open WebUI {version} is in the affected range "
                    "for CVE-2026-154786 (GHSA-p369-m483-pcw7, CVSS "
                    "v3.1 9.6): >=0.13.0 <0.13.5. Your local chat UI "
                    "is wired to a terminal: a page previewed in the "
                    "Browser tab escapes the preview path and calls "
                    "non-admin terminal APIs with the connection "
                    "key -- file read/write/delete and command "
                    "execution as the terminal service account. The "
                    "preview token has no expiry and survives "
                    "preview closure, sign-out and restart until "
                    "connection access is revoked. " + condition_en),
                message_zh=(
                    f"Open WebUI {version} 落在 CVE-2026-154786"
                    "（GHSA-p369-m483-pcw7，CVSS v3.1 9.6）的受影响"
                    "范围内：>=0.13.0 <0.13.5。本地聊天界面连着"
                    "终端：Browser 标签页里预览的页面能逃出预览路径、"
                    "用连接密钥调用非管理员终端 API，以终端服务账号"
                    "读写删文件、执行命令。预览 token 无过期，关预览、"
                    "登出、重启都不失效，直到连接访问权被收回。"
                    + condition_zh),
                fix_en=(
                    "Upgrade Open WebUI to 0.13.5 or later -- "
                    "preferably the latest supported release, since "
                    "other December 2026 advisories were fixed in "
                    "0.14.1. For containers, pull the new image and "
                    "recreate the container; restarting keeps the "
                    "old code. If you cannot upgrade now, set "
                    "ENABLE_TOOL_SERVERS=false (recreate the "
                    "container so it takes effect) or remove the "
                    "terminal-server connection. If untrusted "
                    "content was previewed on an affected version, "
                    "remove the connection or the user's access so "
                    "issued preview tokens stop working, review the "
                    "terminal host, and rotate the connection key "
                    "if it may have been read."),
                fix_zh=(
                    "把 Open WebUI 升级到 0.13.5 或更高——最好直接"
                    "升到最新受支持版，2026 年 12 月的其他公告在 "
                    "0.14.1 才修完。容器部署要拉新镜像重建容器，"
                    "只重启还是旧代码。暂时升不了就设 "
                    "ENABLE_TOOL_SERVERS=false（重建容器才生效）"
                    "或移除终端服务器连接。若受影响版本上预览过"
                    "不可信内容，移除连接或收回用户访问权让已发的"
                    "预览 token 失效，复查终端主机；连接密钥可能"
                    "被读过就轮换。")))
    if not seen_versions and unpinned:
        findings.append(Finding(
            rule="open-webui-version-unknown", severity="low",
            category="version", service="Open WebUI",
            evidence=unpinned[0] + " (version unknown)",
            message_en=(
                "Open WebUI is referenced without a pinned version, "
                "so the installed version is unknown; "
                "CVE-2026-154691 affects >=0.6.16 <0.12.4 and "
                "CVE-2026-154786 affects >=0.13.0 <0.13.5 (with a "
                "configured terminal connection)."),
            message_zh=(
                "Open WebUI 引用没有固定版本，实际版本未知；"
                "CVE-2026-154691 影响 >=0.6.16 <0.12.4，"
                "CVE-2026-154786 影响 >=0.13.0 <0.13.5（且配了"
                "终端连接）。"),
            fix_en=(
                "Check the running version (`pip show open-webui`, "
                "or the container image tag) and pin to the latest "
                "supported release instead of a floating tag."),
            fix_zh=(
                "查实际运行版本（`pip show open-webui` 或容器镜像"
                "tag），并固定到最新受支持版，不要用浮动 tag。")))
    if terminal_present:
        findings.append(Finding(
            rule="open-webui-terminal-connection-present",
            severity="info", category="config", service="Open WebUI",
            evidence=(", ".join(terminal_locations[:3])
                      + ": terminal/tool-server connection config "
                        "present (values not read)"),
            message_en=(
                "Terminal/tool-server connection configuration is "
                "present in the files checked (presence and "
                "location only; keys, tokens and URLs were not "
                "read into this report). This is one precondition "
                "of CVE-2026-154786 on Open WebUI >=0.13.0 "
                "<0.13.5. Presence alone is not exposure -- on a "
                "fixed version it is just a feature."),
            message_zh=(
                "所查文件里存在终端/tool-server 连接配置（只报"
                "存在与位置，密钥、token、URL 都没有读进报告）。"
                "这是 Open WebUI >=0.13.0 <0.13.5 上 "
                "CVE-2026-154786 的前提之一。仅存在不等于暴露"
                "——修复版上它只是个功能。"),
            fix_en=(
                "Keep it if you use it and you are on 0.13.5 or "
                "later (latest supported preferred). On "
                "0.13.0-0.13.4, upgrade first, or remove the "
                "connection / set ENABLE_TOOL_SERVERS=false until "
                "you can."),
            fix_zh=(
                "在 0.13.5 或更高（最好最新受支持版）且用得上就"
                "保留。在 0.13.0–0.13.4 上先升级，或先移除连接/"
                "设 ENABLE_TOOL_SERVERS=false。")))
    if tool_servers is not None:
        findings.append(Finding(
            rule=("open-webui-tool-servers-enabled" if tool_servers
                  else "open-webui-tool-servers-disabled"),
            severity="info", category="config", service="Open WebUI",
            evidence=tool_servers_evidence,
            message_en=(
                "ENABLE_TOOL_SERVERS is explicitly "
                + ("enabled" if tool_servers else "disabled")
                + " in the files checked. "
                + ("Tool Servers being on is one precondition of "
                   "CVE-2026-154786 on 0.13.0-0.13.4; it also "
                   "defaults on when plugins are enabled, so "
                   "absence of this setting would not rule it out."
                   if tool_servers else
                   "With Tool Servers off, the CVE-2026-154786 "
                   "preview escape is blocked; this also disables "
                   "the other tool-server features, so upgrading "
                   "is the complete remedy.")),
            message_zh=(
                "所查文件里 ENABLE_TOOL_SERVERS 明确设为 "
                + ("开启" if tool_servers else "关闭") + "。"
                + ("Tool Servers 开启是 0.13.0–0.13.4 上 "
                   "CVE-2026-154786 的前提之一；插件开启时它默认"
                   "就是开的，没写这个设置也不能排除。"
                   if tool_servers else
                   "Tool Servers 关着时 CVE-2026-154786 的预览"
                   "逃逸被挡住；但其他 tool-server 功能也一起没了，"
                   "升级才是完整修法。")),
            fix_en=(
                "Upgrade to 0.13.5 or later (latest supported "
                "preferred); keep the switch off only as a "
                "stopgap on affected versions."),
            fix_zh=(
                "升级到 0.13.5 或更高（最好最新受支持版）；关开关"
                "只作受影响版本上的临时措施。")))
    return findings


def scan_open_webui_text(text, source):
    return _owui_findings([_owui_signals(text, source)])


def scan_open_webui_project(path, version=None):
    base, findings = Path(path), []
    if version and _parse_version(version) is None:
        findings.append(Finding(
            rule="open-webui-version-unknown", severity="low",
            category="version", service="Open WebUI",
            evidence=f"--open-webui-version {version} (unknown)",
            message_en=(
                f"Could not parse Open WebUI version '{version}', "
                "so affected status is unknown; CVE-2026-154691 "
                "affects >=0.6.16 <0.12.4 and CVE-2026-154786 "
                "affects >=0.13.0 <0.13.5 (with a configured "
                "terminal connection)."),
            message_zh=(
                f"读不懂 Open WebUI 版本 '{version}'，是否受影响"
                "未知；CVE-2026-154691 影响 >=0.6.16 <0.12.4，"
                "CVE-2026-154786 影响 >=0.13.0 <0.13.5（且配了"
                "终端连接）。"),
            fix_en="Check `pip show open-webui`, then re-run.",
            fix_zh="看 `pip show open-webui`，再带版本号重跑。"))
        version = None
    targets = []
    if base.is_file():
        targets = [base]
    elif base.is_dir():
        targets = [base / n for n in _OPEN_WEBUI_FILES]
        targets += sorted(base.glob("*.dist-info/METADATA"))
        targets += sorted(base.glob("open_webui-*.dist-info/METADATA"))
    signals, seen_any = [], False
    # A dist-info folder passed directly carries its version in
    # the folder name even if METADATA is absent.
    m = _OWUI_DISTINFO.search(str(base))
    if m and not version:
        version = m.group(1)
    for fp in dict.fromkeys(targets):
        if fp.is_file():
            seen_any = True
            dm = _OWUI_DISTINFO.search(str(fp))
            text = fp.read_text(errors="replace")
            sig = _owui_signals(text, str(fp))
            if dm and not sig["versions"]:
                sig["versions"].append(
                    (dm.group(1),
                     f"{fp}: open-webui {dm.group(1)} "
                     "(dist-info folder)"))
            signals.append(sig)
    findings += _owui_findings(signals, explicit_version=version)
    if not seen_any and not version and not findings:
        findings.append(Finding(
            rule="open-webui-config-not-found", severity="info",
            category="config", service="Open WebUI",
            evidence=str(base),
            message_en=(
                f"No compose/.env/requirements/pyproject/METADATA "
                f"file in {base} — nothing to check, and no Open "
                "WebUI assumed. Pass --open-webui-version to check "
                "a version."),
            message_zh=(
                f"{base} 里没找到 compose/.env/requirements/"
                "pyproject/METADATA 文件——无可查，也不假设装了 "
                "Open WebUI。查版本请加 --open-webui-version。")))
    elif seen_any and not version and not any(
            s["versions"] or s["unpinned"] for s in signals) \
            and not any(f.category == "version" for f in findings):
        findings.append(Finding(
            rule="open-webui-version-unknown", severity="low",
            category="version", service="Open WebUI",
            evidence=f"{base}: no Open WebUI version pin found "
                     "(version unknown)",
            message_en=(
                "No Open WebUI version pin was found in the files "
                "checked, so the installed version is unknown; "
                "CVE-2026-154691 affects >=0.6.16 <0.12.4 and "
                "CVE-2026-154786 affects >=0.13.0 <0.13.5 (with a "
                "configured terminal connection). Connections "
                "configured in the UI/database are not visible to "
                "this check."),
            message_zh=(
                "所查文件里没找到 Open WebUI 版本钉，实际版本"
                "未知；CVE-2026-154691 影响 >=0.6.16 <0.12.4，"
                "CVE-2026-154786 影响 >=0.13.0 <0.13.5（且配了"
                "终端连接）。界面/数据库里配的连接本检查看不到。"),
            fix_en=(
                "Check the running version (`pip show open-webui`, "
                "or the container image tag) and re-run with "
                "--open-webui-version."),
            fix_zh=(
                "查实际运行版本（`pip show open-webui` 或容器镜像"
                "tag），带 --open-webui-version 重跑。")))
    return findings


# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# n8n CVE-2026-159204 check (read-only)
# --------------------------------------------------------------------------
# Published 2026-12-24, CVSS v4 7.1, CWE-201: four LangChain nodes
# (NVIDIA, Azure AI Foundry, Custom Endpoint, Custom Model Endpoint)
# skip the withoutHostEnvHeaders / getOpenAiClientIdentity guards, so
# an authenticated user who can create credentials and run workflows
# can point the base URL at a server they control and receive the
# host's OPENAI_CUSTOM_HEADERS secrets plus OpenAI organization and
# project identifiers. Affected: >=2.22.0 <2.50.19, >=3.0.0 <3.7.5,
# and 3.8.0; fixed in 2.50.19 / 3.7.5 / 3.8.1. A single-user local
# instance where only trusted people can build workflows is much
# lower risk. This check reads only files you point at: version pins,
# whether OPENAI_CUSTOM_HEADERS is set (presence and location only --
# the value is never printed), and workflow-JSON base URLs on the
# four node types (evidence is scheme://host only; path, query and
# any embedded credentials are redacted). Endpoint hosts are allowed
# by default only on loopback; pass --n8n-allow-host for your real
# provider (a listed host also allows its subdomains).

_N8N_FILES = (
    "package.json", "package-lock.json",
    "docker-compose.yml", "docker-compose.yaml", "compose.yml",
    "compose.yaml", ".env", ".env.local",
    ".env.production", ".env.development",
)
_N8N_PIN = re.compile(
    r"(?<![\w-])n8n(?![\w-])[\"']?\s*(?:@|:|=)\s*[\"']?[\^~>=< ]*v?"
    r"(\d+\.\d+\.\d+)", re.IGNORECASE)
_N8N_UNPINNED = re.compile(
    r"(?<![\w-])n8n(?![\w-])[\"']?\s*(?:@|:|=)\s*[\"']?"
    r"(latest|next|stable)\b", re.IGNORECASE)
_N8N_HEADERS = re.compile(r"\bOPENAI_CUSTOM_HEADERS\b")
_N8N_HEADERS_EMPTY = re.compile(
    r"OPENAI_CUSTOM_HEADERS[\"']?\s*[:=]\s*([\"']{2})?\s*,?\s*(#.*)?$")
# Normalized (lowercase, alphanumerics only) markers for the four
# node types named in the CVE, matched against node type + name so
# both "@n8n/n8n-nodes-langchain.lmChatNvidia" and a node renamed
# "Custom Model Endpoint" are caught.
_N8N_NODE_MARKERS = ("nvidia", "azureopenai", "aifoundry",
                     "customendpoint", "custommodelendpoint")
_N8N_URL_KEYS = ("baseurl",)  # narrowed per cross-review: url/endpoint/host caught webhooks


def _n8n_affected(v: tuple[int, int, int]) -> bool:
    return ((2, 22, 0) <= v < (2, 50, 19)
            or (3, 0, 0) <= v < (3, 7, 5)
            or (3, 8, 0) <= v < (3, 8, 1))


def _n8n_version_finding(version, evidence):
    v = _parse_version(version)
    if v is None or not _n8n_affected(v):
        return None
    return Finding(
        rule="n8n-cve-2026-159204", severity="high", category="version",
        service="n8n", evidence=evidence,
        message_en=(f"n8n {version} is in an affected range for "
                    "CVE-2026-159204 (CVSS v4 7.1): >=2.22.0 <2.50.19, "
                    ">=3.0.0 <3.7.5, or only 3.8.0 on the 3.8 line. The NVIDIA, Azure AI "
                    "Foundry, Custom Endpoint and Custom Model "
                    "Endpoint nodes skip the host-header guards, so "
                    "an authenticated user who can create credentials "
                    "and run workflows can point the base URL at their "
                    "own server and collect the host's "
                    "OPENAI_CUSTOM_HEADERS secrets and OpenAI "
                    "organization/project identifiers. Your custom "
                    "endpoint inherits your host secrets. A "
                    "single-user local instance with only trusted "
                    "workflow builders is much lower risk."),
        message_zh=(f"n8n {version} 落在 CVE-2026-159204（CVSS v4 7.1）"
                    "的受影响范围内：>=2.22.0 <2.50.19、>=3.0.0 "
                    "<3.7.5，或 3.8 线仅 3.8.0。NVIDIA、Azure AI Foundry、"
                    "Custom Endpoint、Custom Model Endpoint 四个节点"
                    "绕过了宿主 header 防护；能建凭证、跑工作流的已"
                    "认证用户把 base URL 指向自己的服务器，就能拿到"
                    "宿主的 OPENAI_CUSTOM_HEADERS 密钥和 OpenAI "
                    "组织/项目标识。自定义 endpoint 会继承宿主密钥。"
                    "单人本地、只有可信的人能建工作流时，风险低得多。"),
        fix_en=("Upgrade n8n to 2.50.19, 3.7.5 or 3.8.1 (whichever "
                "line you are on). If anyone not fully trusted could "
                "create credentials or workflows, rotate the secrets "
                "in OPENAI_CUSTOM_HEADERS, and restrict who can "
                "create credentials and workflows until upgraded."),
        fix_zh=("把 n8n 升级到所在分支的修复版 2.50.19 / 3.7.5 / "
                "3.8.1。如果有不完全信任的人能建凭证或工作流，轮换 "
                "OPENAI_CUSTOM_HEADERS 里的密钥；升级前先收紧谁能"
                "建凭证、建工作流。"))


def _n8n_normalize(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _n8n_node_label(node: dict) -> str | None:
    label = str(node.get("type") or node.get("name") or "")
    haystack = _n8n_normalize(node.get("type", "")) + \
        _n8n_normalize(node.get("name", ""))
    if any(marker in haystack for marker in _N8N_NODE_MARKERS):
        return label or "custom-endpoint node"
    return None


def _n8n_collect_urls(obj, out: list[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            normalized = _n8n_normalize(key)
            if isinstance(value, str) and (
                    normalized in _N8N_URL_KEYS
                    or normalized.endswith("baseurl")):
                out.append(value)
            else:
                _n8n_collect_urls(value, out)
    elif isinstance(obj, list):
        for item in obj:
            _n8n_collect_urls(item, out)


def _n8n_endpoint(value: str):
    """(scheme, host, port) for a base URL, or None. Host only --
    userinfo, path and query (which may carry tokens) are dropped."""
    text = value.strip()
    if not text or "${" in text or "{{" in text or text.startswith("="):
        return None  # empty, env reference, or n8n expression
    try:
        parsed = urllib.parse.urlparse(
            text if "://" in text else "//" + text)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if not host:
        return None
    return (parsed.scheme or "https").lower(), host.lower(), port


def _n8n_host_allowed(host: str, allow_hosts) -> bool:
    if _is_loopback_host(host):
        return True
    return any(host == allowed or host.endswith("." + allowed)
               for allowed in allow_hosts)


def _n8n_workflow_findings(data, source, allow_hosts) -> list[Finding]:
    findings, seen = [], set()

    def visit(obj):
        if isinstance(obj, dict):
            label = _n8n_node_label(obj)
            if label:
                urls: list[str] = []
                _n8n_collect_urls(obj, urls)
                # Redact at collection: keep only scheme://host[:port],
                # never hold the raw URL (may embed credentials).
                endpoints = [e for e in (_n8n_endpoint(u) for u in urls)
                             if e]
                for endpoint in endpoints:
                    if not endpoint:
                        continue
                    scheme, host, port = endpoint
                    if _n8n_host_allowed(host, allow_hosts):
                        continue
                    authority = f"{scheme}://{host}" + \
                        (f":{port}" if port else "")
                    key = (label, authority)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(Finding(
                        rule="n8n-external-custom-endpoint",
                        severity="medium", category="config",
                        service="n8n",
                        evidence=f"{source}: {label} -> {authority} "
                                 "(path/query/credentials redacted)",
                        message_en=(
                            f"A {label} node points at external host "
                            f"{host}. On n8n versions affected by "
                            "CVE-2026-159204 (>=2.22.0 <2.50.19, "
                            ">=3.0.0 <3.7.5, 3.8.0) this node type "
                            "sends the host's OPENAI_CUSTOM_HEADERS "
                            "secrets and OpenAI organization/project "
                            "identifiers to that host. If this is your "
                            "intended provider, allowlist it with "
                            "--n8n-allow-host; if you do not recognize "
                            "it, treat the header secrets as exposed."),
                        message_zh=(
                            f"一个 {label} 节点指向外部 host {host}。"
                            "在受 CVE-2026-159204 影响的 n8n 版本"
                            "（>=2.22.0 <2.50.19、>=3.0.0 <3.7.5、"
                            "3.8.0）上，这类节点会把宿主的 "
                            "OPENAI_CUSTOM_HEADERS 密钥和 OpenAI "
                            "组织/项目标识发到那个 host。如果这是你"
                            "预期的服务商，用 --n8n-allow-host 加白；"
                            "如果不认识它，按 header 密钥已泄露处理。"),
                        fix_en=("Upgrade n8n to 2.50.19 / 3.7.5 / "
                                "3.8.1, verify every custom-endpoint "
                                "base URL belongs to a provider you "
                                "chose, and rotate OPENAI_CUSTOM_HEADERS "
                                "secrets if an unrecognized host ever "
                                "received workflow runs."),
                        fix_zh=("升级 n8n 到 2.50.19 / 3.7.5 / 3.8.1，"
                                "逐个核对自定义 endpoint 的 base URL "
                                "都是你自己选的服务商；若陌生 host 跑过"
                                "工作流，轮换 OPENAI_CUSTOM_HEADERS "
                                "密钥。")))
            for value in obj.values():
                visit(value)
        elif isinstance(obj, list):
            for item in obj:
                visit(item)

    visit(data)
    return findings


def scan_n8n_text(text, source, allow_hosts=()):
    findings, seen_versions = [], set()
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        for m in _N8N_PIN.finditer(line):
            version = m.group(1)
            if version in seen_versions:
                continue
            seen_versions.add(version)
            f = _n8n_version_finding(
                version, f"{source}:{lineno}: n8n {version}")
            if f:
                findings.append(f)
        if _N8N_UNPINNED.search(line):
            findings.append(Finding(
                rule="n8n-version-unknown", severity="low",
                category="version", service="n8n",
                evidence=f"{source}:{lineno}: n8n (unpinned tag, "
                         "version unknown)",
                message_en=("n8n is referenced by an unpinned tag, so "
                            "the installed version is unknown; "
                            "CVE-2026-159204 affects >=2.22.0 "
                            "<2.50.19, >=3.0.0 <3.7.5 and 3.8.0."),
                message_zh=("n8n 用的是未固定 tag，实际版本未知；"
                            "CVE-2026-159204 影响 >=2.22.0 <2.50.19、"
                            ">=3.0.0 <3.7.5 和 3.8.0。"),
                fix_en=("Pin n8n to 2.50.19, 3.7.5 or 3.8.1 or later "
                        "on your release line instead of a floating "
                        "tag."),
                fix_zh=("把 n8n 固定到所在分支的 2.50.19 / 3.7.5 / "
                        "3.8.1 或更高，不要用浮动 tag。")))
        if _N8N_HEADERS.search(line) \
                and not _N8N_HEADERS_EMPTY.search(line):
            findings.append(Finding(
                rule="n8n-openai-custom-headers-set", severity="info",
                category="config", service="n8n",
                evidence=f"{source}:{lineno}: OPENAI_CUSTOM_HEADERS "
                         "is set (value not printed)",
                message_en=("OPENAI_CUSTOM_HEADERS is set here "
                            "(presence only; the value was not read "
                            "into this report). These are the host "
                            "secrets CVE-2026-159204 can leak to a "
                            "custom-endpoint base URL on affected n8n "
                            "versions. Presence alone is not a "
                            "finding of exposure."),
                message_zh=("这里设置了 OPENAI_CUSTOM_HEADERS（只报"
                            "存在，值没有读进报告）。这正是 "
                            "CVE-2026-159204 在受影响 n8n 版本上能漏"
                            "给自定义 endpoint base URL 的宿主密钥。"
                            "仅存在不等于已泄露。"),
                fix_en=("Keep it if your provider needs it; upgrade "
                        "n8n to 2.50.19 / 3.7.5 / 3.8.1, and rotate "
                        "these secrets if anyone not fully trusted "
                        "could create credentials or workflows on an "
                        "affected version."),
                fix_zh=("服务商需要就保留；把 n8n 升级到 2.50.19 / "
                        "3.7.5 / 3.8.1；若受影响版本上曾有不完全"
                        "信任的人能建凭证或工作流，轮换这些密钥。")))
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, (dict, list)):
        findings += _n8n_workflow_findings(data, source, allow_hosts)
    return findings


def scan_n8n_project(path, version=None, allow_hosts=()):
    base, findings = Path(path), []
    allowed = tuple(h.strip().lower().lstrip(".")
                    for h in allow_hosts if h and h.strip())
    if version:
        if _parse_version(version) is None:
            findings.append(Finding(
                rule="n8n-version-unknown", severity="low",
                category="version", service="n8n",
                evidence=f"--n8n-version {version} (unknown)",
                message_en=(f"Could not parse n8n version "
                            f"'{version}', so affected status is "
                            "unknown; CVE-2026-159204 affects "
                            ">=2.22.0 <2.50.19, >=3.0.0 <3.7.5 and "
                            "3.8.0, fixed in 2.50.19 / 3.7.5 / 3.8.1."),
                message_zh=(f"读不懂 n8n 版本 '{version}'，是否受影响"
                            "未知；CVE-2026-159204 影响 >=2.22.0 "
                            "<2.50.19、>=3.0.0 <3.7.5 和 3.8.0，"
                            "修复版 2.50.19 / 3.7.5 / 3.8.1。"),
                fix_en="Check `n8n --version`, then re-run with it.",
                fix_zh="看 `n8n --version`，再带版本号重跑。"))
        else:
            f = _n8n_version_finding(version, f"--n8n-version {version}")
            if f:
                findings.append(f)
    if base.is_file():
        targets = [base]
    elif base.is_dir():
        targets = [base / n for n in _N8N_FILES] + \
            sorted(p for p in base.rglob("*.json")
                   if "node_modules" not in p.parts)
    else:
        targets = []
    seen_any = False
    for fp in dict.fromkeys(targets):
        if fp.is_file():
            seen_any = True
            findings += scan_n8n_text(
                fp.read_text(errors="replace"), str(fp),
                allow_hosts=allowed)
    if not seen_any and not version:
        findings.append(Finding(
            rule="n8n-config-not-found", severity="info",
            category="config", service="n8n", evidence=str(base),
            message_en=(f"No package/compose/.env/workflow-JSON file "
                        f"in {base} — nothing to check, and no n8n "
                        "assumed. Pass --n8n-version to check a "
                        "version."),
            message_zh=(f"{base} 里没找到 package/compose/.env/"
                        "工作流 JSON 文件——无可查，也不假设装了 n8n。"
                        "查版本请加 --n8n-version。")))
    # The same affected pin often appears in package.json and the
    # lockfile; report each affected version once.
    deduped, seen = [], set()
    for f in findings:
        key = (f.rule, f.message_en) if f.rule in (
            "n8n-cve-2026-159204", "n8n-openai-custom-headers-set",
            "n8n-version-unknown") else (f.rule, f.evidence)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


# --------------------------------------------------------------------------
# Optional loopback probe (off by default)
# --------------------------------------------------------------------------

def probe_port(port: int, timeout: float = 0.75) -> dict:
    """One HTTP GET to 127.0.0.1:<port>/. Never leaves the machine."""
    url = f"http://127.0.0.1:{port}/"
    request = urllib.request.Request(url, headers={"User-Agent": "local-ai-audit"})
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None  # never follow: probe must stay on 127.0.0.1
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as resp:
            return {"port": port, "status": resp.status,
                    "server": resp.headers.get("Server", "")}
    except urllib.error.HTTPError as exc:
        return {"port": port, "status": exc.code,
                "server": exc.headers.get("Server", "") if exc.headers else ""}
    except (urllib.error.URLError, OSError) as exc:
        return {"port": port, "status": None, "error": type(exc).__name__}


def evaluate_probe(listener: Listener, probe: dict) -> Finding | None:
    """Confirm unauthenticated reachability only matters if already exposed."""
    if probe.get("status") != 200 or listener.scope == "loopback":
        return None
    name = listener.service or f"port {listener.port}"
    return Finding(
        rule="probe-unauthenticated", severity="high", category="probe",
        service=name, port=listener.port,
        evidence=f"GET http://127.0.0.1:{listener.port}/ -> 200",
        message_en=(f"{name} answered an unauthenticated request with HTTP 200 "
                    "while bound beyond localhost — exposure is confirmed, "
                    "not theoretical."),
        message_zh=(f"{name} 在绑定非本机地址的同时，无鉴权请求返回了 HTTP 200"
                    "——暴露已被证实，不是理论风险。"),
        fix_en=_FIX_BIND_EN, fix_zh=_FIX_BIND_ZH,
    )


# --------------------------------------------------------------------------
# Top level
# --------------------------------------------------------------------------

def run_audit(*, config_paths: list[str] | None = None,
              comfyui_dirs: list[str] | None = None,
              envkit_dirs: list[str] | None = None,
              envkit_version: str | None = None,
              mcp_memory_dirs: list[str] | None = None,
              mcp_memory_version: str | None = None,
              mcp_shell_dirs: list[str] | None = None,
              mcp_shell_version: str | None = None,
              fastmcp_dirs: list[str] | None = None,
              fastmcp_version: str | None = None,
              ggml_rpc_dirs: list[str] | None = None,
              ggml_rpc_build: str | None = None,
              open_webui_dirs: list[str] | None = None,
              open_webui_version: str | None = None,
              n8n_dirs: list[str] | None = None,
              n8n_version: str | None = None,
              n8n_allow_hosts: list[str] | None = None,
              all_ports: bool = False, probe: bool = False,
              check_env: bool = True, check_sockets: bool = True,
              env: dict[str, str] | None = None,
              listeners: list[Listener] | None = None) -> AuditResult:
    findings: list[Finding] = []
    probes: list[dict] = []
    incomplete = False
    reason = ""

    if listeners is None and check_sockets:
        try:
            listeners = enumerate_listeners()
        except RuntimeError as exc:
            listeners = []
            incomplete = True
            reason = str(exc)
    listeners = listeners or []
    # Report known-service listeners (plus everything with --all-ports).
    reported = [l for l in listeners if all_ports or l.port in KNOWN_SERVICES]
    findings += evaluate_listeners(listeners, all_ports=all_ports)

    if check_env:
        findings += evaluate_env(env)

    for path in config_paths or []:
        try:
            findings += scan_config_file(path)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read config {path}: {exc.strerror or exc}"

    for path in comfyui_dirs or []:
        try:
            findings += scan_comfyui_easy_use(path)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read ComfyUI dir {path}: {exc.strerror or exc}"

    for path in envkit_dirs or []:
        try:
            findings += scan_envkit_project(path, version=envkit_version)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read EnvKit project {path}: {exc.strerror or exc}"
    for path in mcp_memory_dirs or []:
        try:
            findings += scan_mcp_memory_project(
                path, version=mcp_memory_version)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read mcp-memory-service project {path}: {exc.strerror or exc}"
    if mcp_memory_version and not mcp_memory_dirs:
        findings += scan_mcp_memory_project("", version=mcp_memory_version)
    for path in mcp_shell_dirs or []:
        try:
            findings += scan_mcp_shell_project(
                path, version=mcp_shell_version)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read mcp-shell-server project {path}: {exc.strerror or exc}"
    if mcp_shell_version and not mcp_shell_dirs:
        findings += scan_mcp_shell_project("", version=mcp_shell_version)
    for path in fastmcp_dirs or []:
        try:
            findings += scan_fastmcp_project(path, version=fastmcp_version)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read FastMCP project {path}: {exc.strerror or exc}"
    if fastmcp_version and not fastmcp_dirs:
        findings += scan_fastmcp_project("", version=fastmcp_version)
    for path in ggml_rpc_dirs or []:
        try:
            findings += scan_ggml_rpc_project(path, build=ggml_rpc_build)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read ggml-rpc project {path}: {exc.strerror or exc}"
    if ggml_rpc_build and not ggml_rpc_dirs:
        findings += scan_ggml_rpc_project("", build=ggml_rpc_build)

    for path in open_webui_dirs or []:
        try:
            findings += scan_open_webui_project(
                path, version=open_webui_version)
        except OSError as exc:
            incomplete = True
            reason = f"cannot read Open WebUI project {path}: {exc.strerror or exc}"
    if open_webui_version and not open_webui_dirs:
        findings += scan_open_webui_project(
            "", version=open_webui_version)
    for path in n8n_dirs or []:
        try:
            findings += scan_n8n_project(
                path, version=n8n_version,
                allow_hosts=n8n_allow_hosts or ())
        except OSError as exc:
            incomplete = True
            reason = f"cannot read n8n project {path}: {exc.strerror or exc}"
    if n8n_version and not n8n_dirs:
        findings += scan_n8n_project("", version=n8n_version,
                                     allow_hosts=n8n_allow_hosts or ())

    if envkit_version and not envkit_dirs:
        findings += scan_envkit_project(".", version=envkit_version)[:1] \
            if _parse_version(envkit_version) is None or \
            _parse_version(envkit_version) < _ENVKIT_FIXED else []

    if probe:
        seen_ports: set[int] = set()
        for listener in reported:
            if listener.port in seen_ports or listener.port not in KNOWN_SERVICES:
                continue
            seen_ports.add(listener.port)
            result = probe_port(listener.port)
            probes.append(result)
            finding = evaluate_probe(listener, result)
            if finding:
                findings.append(finding)

    findings.sort(key=lambda f: -_SEVERITY_ORDER.index(f.severity))
    score = min(100, sum(SEVERITY_POINTS[f.severity] for f in findings))
    severities = {f.severity for f in findings}
    if severities & {"critical", "high"}:
        verdict = "EXPOSED"
    elif severities & {"medium", "low"}:
        verdict = "WARNING"
    elif incomplete:
        verdict = "INCOMPLETE"
    else:
        verdict = "OK"
    return AuditResult(verdict=verdict, risk_score=score, listeners=reported,
                       findings=findings, probes=probes,
                       incomplete=incomplete, incomplete_reason=reason)
