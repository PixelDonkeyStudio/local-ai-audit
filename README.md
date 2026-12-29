# local-ai-audit

English | [简体中文](README.zh-CN.md)

**Your local AI is only local if it is bound to localhost. Check in one command.**

![local-ai-audit — terminal](assets/demo.svg)

`local-ai-audit` is a small, dependency-free, **read-only** exposure check for
the services people run on 8/16 GB GPUs. Ollama, ComfyUI, llama.cpp server,
LM Studio and friends mostly ship with **no built-in authentication** — safe
on `127.0.0.1`, but one `0.0.0.0`, one `--listen`, or one Docker port publish
and anyone on your network (or, with port-forwarding, the internet) can use
your GPU, read your prompts, or — with ComfyUI/Jupyter — run code.

It checks, without changing anything:

- **Listening ports** — enumerates listening TCP sockets (`/proc` on Linux,
  read-only `netstat`/`ss` elsewhere) and flags known local-AI services
  bound beyond localhost: Ollama `11434`, llama.cpp/LocalAI `8080`,
  ComfyUI `8188`, LM Studio `1234`, Jan `1337`, text-generation-webui
  `5000`, KoboldCpp `5001`, Gradio/SD WebUI `7860`, vLLM `8000`,
  Open WebUI `3000`, Jupyter `8888`, InvokeAI `9090`.
  Severity reflects what exposure buys an attacker: ComfyUI/Jupyter/Gradio
  (code execution) are critical, model servers high, auth-fronted UIs medium;
  LAN binds score one step below all-interfaces, public binds are critical.
- **Environment variables** — `OLLAMA_HOST=0.0.0.0`, `OLLAMA_ORIGINS=*`,
  `GRADIO_SERVER_NAME`, `LLAMA_ARG_HOST`, and friends.
- **Config files you point it at** (`--config`, repeatable) — `host: 0.0.0.0`,
  bare `--listen`, Gradio `share=True` public tunnels, CORS wildcards,
  disabled auth, empty Jupyter token, and plaintext secrets
  (**values are redacted in the report, never printed**).
- **Optional `--probe`** — one HTTP GET to `127.0.0.1` on each listening
  known port to confirm unauthenticated access. Loopback only, off by
  default; nothing is contacted over the network without it.
- **ComfyUI-Easy-Use version** (`--comfyui-dir`, repeatable) — reads the
  installed node pack's version and checks it against CVE-2026-155917
  (1.3.6–1.4.2: a shared workflow's simpleMath formula runs Python via
  `eval()`). Also reads `py/libs/math.py`, so a patched main checkout
  isn't flagged as vulnerable. Advisory:
  [advisories/CVE-2026-155917.md](advisories/CVE-2026-155917.md)

- **EnvKit project config** (`--envkit-dir`, repeatable, plus
  `--envkit-version`) — lists repository-controlled commands in
  `envkit.json` processes/tasks and Composer/npm clone scripts
  (CVE-2026-156561: EnvKit before 1.0.13 could run them without
  confirmation, including via MCP). Read-only, never executes them;
  it does not detect your EnvKit app version by itself. Advisory:
  [advisories/CVE-2026-156561.md](advisories/CVE-2026-156561.md)

- **mcp-memory-service CVE batch** (`--mcp-memory-dir`, repeatable, plus
  `--mcp-memory-version`) — checks a project folder read-only for the
  19 CVE ids VulnCheck published on 2026-12-22 (CVE-2026-157275 to
  CVE-2026-157293, flaws already fixed upstream; 13.6.0 is the safe
  line): version pins below 13.6.0, non-loopback
  `MCP_SSE_HOST`/`MCP_HTTP_HOST`, and default/placeholder
  `MCP_API_KEY` values (redacted, never printed). Advisory:
  [advisories/mcp-memory-service-cve-wave-20261222.md](advisories/mcp-memory-service-cve-wave-20261222.md)

- **mcp-shell-server CVE-2026-85735** (`--mcp-shell-dir`, repeatable,
  plus `--mcp-shell-version`) — checks a project folder read-only for
  GHSA-56qh-7rgp-wfgr (before 1.1.2, allowlisted git could run
  arbitrary commands via unfiltered `git -c` config keys such as
  `core.fsmonitor`): version pins below 1.1.2, an upgrade reminder
  below 1.1.15 (current on PyPI on 2026-12-22), and git in
  `ALLOW_COMMANDS`/`ALLOW_PATTERNS`. Advisory:
  [advisories/CVE-2026-85735.md](advisories/CVE-2026-85735.md)

- **FastMCP 2026-12-22 advisories** (`--fastmcp-dir`, repeatable, plus
  `--fastmcp-version`) — checks a project folder read-only for the
  five GHSA fixed in 3.4.17/4.2.11 (lead GHSA-c2xp-w798-5c6j, CVSS
  3.1 8.8, malicious MCP server → client code execution):
  fastmcp/fastmcp-slim/fastmcp-tasks pins below the floors and any
  2.x (no patched 2.x release). Advisory:
  [advisories/fastmcp-2026-12-22.md](advisories/fastmcp-2026-12-22.md)

- **llama.cpp ggml-rpc CVE-2026-158483** (`--ggml-rpc-dir`, repeatable,
  plus `--ggml-rpc-build`; port 50052 in the main socket scan) —
  unauthenticated heap out-of-bounds in `deserialize_tensor()`
  through build b13638, no fixed version listed 2026-12-23. Flags
  non-loopback binds and builds at/below b13638; never connects to
  an RPC server. Advisory:
  [advisories/CVE-2026-158483.md](advisories/CVE-2026-158483.md)

- **Open WebUI CVE-2026-154786 + CVE-2026-154691**
  (`--open-webui-dir`, repeatable, plus `--open-webui-version`) —
  your local chat UI is wired to a terminal: on >=0.13.0 <0.13.5
  with Tool Servers on and a configured terminal-server
  connection, a page previewed in the Browser tab escapes the
  preview path and runs commands on the terminal host with the
  connection key (CVSS v3.1 9.6; fixed 0.13.5; a default install
  with no terminal connection is not affected), and on >=0.6.16
  <0.12.4 a crafted chat link runs script in a signed-in session
  and can read the session token (CVSS v3.1 8.1; fixed 0.12.4).
  Each CVE is judged against its own range — 0.12.4–0.12.x is in
  neither. Flags version pins (compose image tag, pip pin,
  dist-info), explicit `ENABLE_TOOL_SERVERS` state, and
  terminal/tool-server connection config presence (values never
  printed). Advisory:
  [advisories/CVE-2026-154786.md](advisories/CVE-2026-154786.md)


- **n8n CVE-2026-159204** (`--n8n-dir`, repeatable, plus
  `--n8n-version` and `--n8n-allow-host`) — your custom endpoint
  inherits your host secrets: on >=2.22.0 <2.50.19, >=3.0.0 <3.7.5
  and only 3.8.0 on the 3.8 line, the NVIDIA / Azure AI Foundry / Custom Endpoint /
  Custom Model Endpoint nodes send host `OPENAI_CUSTOM_HEADERS`
  secrets to whatever base URL a workflow author sets (CVSS v4
  7.1; fixed in 2.50.19 / 3.7.5 / 3.8.1). Flags affected pins,
  `OPENAI_CUSTOM_HEADERS` presence in env/compose files (value
  never printed), and external base-URL hosts on those nodes in
  workflow JSON (loopback allowed by default, `--n8n-allow-host`
  for your provider). Advisory:
  [advisories/CVE-2026-159204.md](advisories/CVE-2026-159204.md)

Pure Python standard library. Output in English or Chinese (`--lang zh`),
human-readable or `--json` for CI/agents.

## Install

```bash
git clone https://github.com/PixelDonkeyStudio/local-ai-audit.git
cd local-ai-audit
pip install .
# or run without installing:
PYTHONPATH=src python -m local_ai_audit scan
```

## Usage

```bash
local-ai-audit scan                      # ports + environment
local-ai-audit scan --lang zh            # Chinese output / 中文输出
local-ai-audit scan --config comfyui.yaml --config run.bat
local-ai-audit scan --all-ports          # also flag unknown exposed ports
local-ai-audit scan --probe --json       # confirm unauthenticated access
local-ai-audit scan --comfyui-dir ~/ComfyUI   # Easy-Use CVE-2026-155917 check
local-ai-audit scan --envkit-dir ./project --envkit-version 1.0.12  # EnvKit CVE-2026-156561
local-ai-audit scan --mcp-memory-dir ./project   # mcp-memory-service CVE batch, safe line 13.6.0
local-ai-audit scan --mcp-shell-dir ./project    # mcp-shell-server CVE-2026-85735, fixed 1.1.2
local-ai-audit scan --fastmcp-dir ./project      # FastMCP 2026-12-22 advisories, fixed 3.4.17/4.2.11
local-ai-audit scan --ggml-rpc-build b13638      # llama.cpp ggml-rpc CVE-2026-158483, through b13638
local-ai-audit scan --open-webui-dir ./project   # Open WebUI CVE-2026-154786/154691, fixed 0.13.5/0.12.4
local-ai-audit scan --n8n-dir ./project          # n8n CVE-2026-159204, fixed 2.50.19/3.7.5/3.8.1
```

Example:

```text
local-ai-audit — local AI exposure check (read-only)
  verdict: EXPOSED   risk score: 25/100

Local AI services listening:
  0.0.0.0:11434  Ollama  [EXPOSED beyond localhost]
  127.0.0.1:8080  llama.cpp server / LocalAI  [localhost only]

Findings:
  ▲▲ [high] exposed-port: Ollama is listening on all network interfaces
      (0.0.0.0:11434), not just localhost. Anyone who can reach that
      address can use it; most local-AI services have no built-in
      authentication.
      0.0.0.0:11434
      fix: Bind it to 127.0.0.1 only (e.g. host 127.0.0.1), or put it
      behind a firewall/VPN and enable its API key/auth if it has one.
```

### Verdicts and exit codes (CI-friendly)

| Verdict      | Meaning                                          | Exit |
|--------------|--------------------------------------------------|------|
| `OK`         | Known services are localhost-only or not running | 0    |
| `WARNING`    | Medium/low findings (e.g. CORS wildcard)         | 1    |
| `EXPOSED`    | High/critical: reachable beyond localhost        | 2    |
| `INCOMPLETE` | A check could not run (no socket source, unreadable config) | 3 |

## Why

Exposed local-AI services are found by scanners every day: Ollama instances
bound to `0.0.0.0` get used by strangers, and exposed ComfyUI instances get
mined on. The fix is usually one line — bind `127.0.0.1` — but first you
have to know. We built this after auditing our own 8/16 GB workstation,
where every service now has to pass this check before it stays running.
Companion tool: [gguf-guard](https://github.com/PixelDonkeyStudio/gguf-guard) scans
model files before you run them; local-ai-audit checks the services after
you start them.

## Limits

- **Read-only and local**: it never changes config, never sends credentials,
  and (without `--probe`) never opens a network connection. It also cannot
  see your firewall rules, router port-forwarding, Tailscale/ngrok tunnels,
  or a reverse proxy in front of a service — a localhost bind behind a
  public tunnel is still public.
- Port numbers identify services by convention; another program on `11434`
  will be reported as Ollama. Use `--all-ports` to see everything exposed.
- Config scanning is pattern matching on files you name; it does not hunt
  the filesystem for configs, and a clean scan is not proof a config is safe.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests use synthetic `/proc`/`netstat`/`ss` output, synthetic configs, and a
loopback HTTP server for the probe — no real services needed.

## License

MIT © 2026 PixelDonkeyStudio. Part of the PixelDonkeyStudio local-AI
toolkit for 8/16 GB GPUs — see https://pixeldonkeystudio.com
