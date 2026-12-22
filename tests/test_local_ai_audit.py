import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from local_ai_audit.audit import (  # noqa: E402
    Listener,
    evaluate_env,
    evaluate_listeners,
    evaluate_probe,
    parse_netstat_unix,
    parse_netstat_windows,
    parse_proc_net,
    parse_ss,
    probe_port,
    redact,
    run_audit,
    scan_comfyui_easy_use,
    scan_config_text,
    scan_envkit_project,
    scan_mcp_memory_project,
    scan_mcp_memory_text,
)
from local_ai_audit.cli import main  # noqa: E402


class TestParsing(unittest.TestCase):
    def test_proc_net_ipv4_listen_only(self):
        # 0100007F = 127.0.0.1, 2CAA = 11434, state 0A = LISTEN
        # second line state 01 = ESTABLISHED, must be ignored
        text = (
            "  sl  local_address rem_address   st\n"
            "   0: 0100007F:2CAA 00000000:0000 0A\n"
            "   1: 00000000:1FFC 0100007F:1234 01\n"
        )
        listeners = parse_proc_net(text, "ipv4")
        self.assertEqual(len(listeners), 1)
        self.assertEqual((listeners[0].address, listeners[0].port),
                         ("127.0.0.1", 11434))
        self.assertEqual(listeners[0].scope, "loopback")

    def test_proc_net_ipv6_all_interfaces(self):
        text = ("  sl  local_address                         rem_address st\n"
                "   0: 00000000000000000000000000000000:1FFC "
                "00000000000000000000000000000000:0000 0A\n")
        listeners = parse_proc_net(text, "ipv6")
        self.assertEqual(listeners[0].port, 8188)
        self.assertEqual(listeners[0].scope, "all-interfaces")

    def test_netstat_windows(self):
        text = ("  TCP    0.0.0.0:11434          0.0.0.0:0              "
                "LISTENING       4321\n"
                "  TCP    [::1]:8188             [::]:0                 "
                "LISTENING       999\n"
                "  TCP    192.168.1.5:5000       192.168.1.9:60000      "
                "ESTABLISHED     111\n")
        listeners = parse_netstat_windows(text)
        self.assertEqual([(l.address, l.port, l.pid) for l in listeners],
                         [("0.0.0.0", 11434, 4321), ("::1", 8188, 999)])

    def test_ss(self):
        text = ('LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* '
                'users:(("llama-server",pid=777,fd=3))\n')
        listeners = parse_ss(text)
        self.assertEqual(listeners[0].process, "llama-server")
        self.assertEqual(listeners[0].pid, 777)

    def test_netstat_unix(self):
        text = "tcp4       0      0  *.11434                *.*                    LISTEN\n"
        listeners = parse_netstat_unix(text)
        self.assertEqual(listeners[0].scope, "all-interfaces")


class TestListenerEvaluation(unittest.TestCase):
    def test_loopback_is_clean(self):
        findings = evaluate_listeners([Listener("127.0.0.1", 11434),
                                       Listener("::1", 8188, "ipv6")])
        self.assertEqual(findings, [])

    def test_ollama_all_interfaces_high(self):
        findings = evaluate_listeners([Listener("0.0.0.0", 11434)])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].service, "Ollama")

    def test_comfyui_all_interfaces_critical(self):
        findings = evaluate_listeners([Listener("0.0.0.0", 8188)])
        self.assertEqual(findings[0].severity, "critical")

    def test_lan_bind_downgraded(self):
        findings = evaluate_listeners([Listener("192.168.1.20", 11434)])
        self.assertEqual(findings[0].severity, "medium")

    def test_public_bind_critical(self):
        findings = evaluate_listeners([Listener("203.0.113.7", 3000)])
        self.assertEqual(findings[0].severity, "critical")

    def test_unknown_port_ignored_unless_all_ports(self):
        listeners = [Listener("0.0.0.0", 22)]
        self.assertEqual(evaluate_listeners(listeners), [])
        self.assertEqual(len(evaluate_listeners(listeners, all_ports=True)), 1)


class TestEnv(unittest.TestCase):
    def test_ollama_host_all_interfaces(self):
        findings = evaluate_env({"OLLAMA_HOST": "0.0.0.0:11434"})
        self.assertEqual([f.rule for f in findings], ["env-bind-all"])

    def test_ollama_host_loopback_clean(self):
        self.assertEqual(evaluate_env({"OLLAMA_HOST": "127.0.0.1:11434"}), [])

    def test_ollama_origins_wildcard(self):
        findings = evaluate_env({"OLLAMA_ORIGINS": "*"})
        self.assertEqual(findings[0].severity, "medium")


class TestConfigScan(unittest.TestCase):
    def test_bind_all_and_share(self):
        text = 'host = "0.0.0.0"\napp.launch(share=True)\n'
        rules = {f.rule for f in scan_config_text(text, "app.py")}
        self.assertEqual(rules, {"config-bind-all", "config-gradio-share"})

    def test_bare_listen_flag(self):
        text = "python main.py --listen --port 8188\n"
        rules = {f.rule for f in scan_config_text(text, "run.bat")}
        self.assertIn("config-listen-flag", rules)

    def test_listen_loopback_clean(self):
        text = "python main.py --listen 127.0.0.1 --port 8188\n"
        self.assertEqual(scan_config_text(text, "run.bat"), [])

    def test_comments_ignored(self):
        self.assertEqual(scan_config_text('# host = "0.0.0.0"\n', "x"), [])

    def test_secret_redacted(self):
        secret = "sk-live-1234567890abcdef"
        findings = scan_config_text(f'api_key = "{secret}"\n', "cfg.yaml")
        self.assertEqual(len(findings), 1)
        self.assertNotIn(secret, findings[0].evidence)
        self.assertIn("***redacted***", findings[0].evidence)

    def test_redact_bearer(self):
        self.assertNotIn("abc123token", redact("Authorization: Bearer abc123token"))

    def test_jupyter_empty_token(self):
        findings = scan_config_text("c.ServerApp.token = ''\n", "jupyter.py")
        self.assertTrue(any(f.rule == "config-jupyter-no-token"
                            and f.severity == "critical" for f in findings))


class TestProbe(unittest.TestCase):
    def test_probe_loopback_server_and_evaluation(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            probe = probe_port(server.server_address[1])
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(probe["status"], 200)
        # loopback bind: confirmed-local is not a finding
        self.assertIsNone(evaluate_probe(
            Listener("127.0.0.1", 11434), {"status": 200}))
        # exposed bind + unauthenticated 200: confirmed exposure
        finding = evaluate_probe(Listener("0.0.0.0", 11434), {"status": 200})
        self.assertEqual(finding.rule, "probe-unauthenticated")


class TestRunAuditAndCli(unittest.TestCase):
    def test_verdicts_and_exit_codes(self):
        ok = run_audit(listeners=[Listener("127.0.0.1", 11434)], env={})
        self.assertEqual((ok.verdict, ok.exit_code()), ("OK", 0))
        exposed = run_audit(listeners=[Listener("0.0.0.0", 8188)], env={})
        self.assertEqual((exposed.verdict, exposed.exit_code()), ("EXPOSED", 2))
        warning = run_audit(listeners=[], env={"OLLAMA_ORIGINS": "*"})
        self.assertEqual((warning.verdict, warning.exit_code()), ("WARNING", 1))

    def test_missing_config_is_incomplete_not_crash(self):
        result = run_audit(listeners=[], env={},
                           config_paths=["/nonexistent/nope.yaml"])
        self.assertTrue(result.incomplete)
        self.assertEqual(result.verdict, "INCOMPLETE")
        self.assertEqual(result.exit_code(), 3)

    def test_cli_json_and_zh(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.yaml"
            cfg.write_text('host: "0.0.0.0"\n')
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["scan", "--json", "--lang", "zh",
                             "--no-sockets", "--no-env",
                             "--config", str(cfg)])
            payload = json.loads(out.getvalue())
            self.assertEqual(code, 2)
            self.assertEqual(payload["verdict"], "EXPOSED")
            self.assertIn("所有网卡", payload["findings"][0]["message"])

    def test_cli_human_output(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--no-sockets", "--no-env"])
        self.assertEqual(code, 0)
        self.assertIn("OK", out.getvalue())


class TestReviewFixes(unittest.TestCase):
    def test_listen_equals_form(self):
        from local_ai_audit.audit import scan_config_text
        rules=[f.rule for f in scan_config_text("python main.py --listen=0.0.0.0","x")]
        self.assertIn("config-listen-flag",rules)
        rules=[f.rule for f in scan_config_text("python main.py --listen=127.0.0.1","x")]
        self.assertNotIn("config-listen-flag",rules)

class TestEasyUseCve(unittest.TestCase):
    def _install(self, tmp, version=None, math_text=None, readme=None):
        node = Path(tmp) / "custom_nodes" / "ComfyUI-Easy-Use"
        node.mkdir(parents=True)
        if version is not None:
            (node / "pyproject.toml").write_text(
                f'[project]\nname = "comfyui-easy-use"\nversion = "{version}"\n')
        if readme is not None:
            (node / "README.md").write_text(readme)
        if math_text is not None:
            libs = node / "py" / "libs"
            libs.mkdir(parents=True)
            (libs / "math.py").write_text(math_text)
        return tmp

    def test_affected_version_with_eval_is_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._install(tmp, "1.4.2",
                                 "def evaluate_formula(f):\n    return eval(f)\n")
            findings = scan_comfyui_easy_use(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "high")
            self.assertIn("CVE-2026-155917", findings[0].message_en)
            self.assertIn("1.4.2", findings[0].evidence)

    def test_affected_range_boundaries(self):
        for version, expected in (("1.3.5", 0), ("1.3.6", 1),
                                  ("1.4.2", 1), ("1.4.3", 0), ("2.0.0", 0)):
            with tempfile.TemporaryDirectory() as tmp:
                root = self._install(tmp, version)
                self.assertEqual(len(scan_comfyui_easy_use(root)), expected,
                                 version)

    def test_patched_main_downgraded_to_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._install(
                tmp, "1.4.2",
                "import ast\ndef evaluate_formula(f):\n"
                "    return ast.literal_eval(f)\n")
            findings = scan_comfyui_easy_use(root)
            self.assertEqual(findings[0].severity, "info")

    def test_version_from_readme_changelog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._install(tmp, readme="# x\n\n**v1.4.1**\n- stuff\n")
            findings = scan_comfyui_easy_use(root)
            self.assertEqual(findings[0].severity, "high")
            self.assertIn("README.md changelog", findings[0].evidence)

    def test_not_installed_and_unknown_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan_comfyui_easy_use(tmp)
            self.assertEqual(findings[0].rule,
                             "comfyui-easy-use-not-found")
            self.assertEqual(findings[0].severity, "info")
        with tempfile.TemporaryDirectory() as tmp:
            root = self._install(tmp)
            findings = scan_comfyui_easy_use(root)
            self.assertEqual(findings[0].severity, "low")

    def test_node_dir_itself_accepted_and_run_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._install(tmp, "1.4.0")
            node = Path(root) / "custom_nodes" / "ComfyUI-Easy-Use"
            self.assertEqual(len(scan_comfyui_easy_use(node)), 1)
            result = run_audit(listeners=[], env={}, comfyui_dirs=[root])
            self.assertEqual(result.verdict, "EXPOSED")
            self.assertEqual(result.exit_code(), 2)


class TestEnvKitCve(unittest.TestCase):
    def _project(self, tmp):
        root = Path(tmp)
        (root / "envkit.json").write_text(json.dumps({
            "schema": 3,
            "processes": [{"label": "vite", "command": "npm run dev"}],
            "tasks": {"setup": {"commands": ["composer install", "curl x | sh"]}},
            "hooks": {"post-setup": ["setup"]},
        }))
        (root / "composer.json").write_text(json.dumps(
            {"scripts": {"post-install-cmd": ["php artisan migrate"],
                         "test": ["phpunit"]}}))
        (root / "package.json").write_text(json.dumps(
            {"scripts": {"postinstall": "node setup.js", "dev": "vite"}}))
        return root

    def test_commands_listed_medium_without_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan_envkit_project(self._project(tmp))
            cmds = [f for f in findings if f.rule == "envkit-repo-command"]
            self.assertEqual(len(cmds), 5)  # process+2 tasks+composer+npm
            self.assertTrue(all(f.severity == "medium" for f in cmds))
            evidence = " ".join(f.evidence for f in cmds)
            self.assertIn("curl x | sh", evidence)
            self.assertNotIn("phpunit", evidence)  # non-clone script skipped
            self.assertNotIn("vite\"", evidence.replace("processes[vite]", ""))

    def test_vulnerable_version_high_and_fixed_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            findings = scan_envkit_project(root, version="1.0.12")
            self.assertEqual(findings[0].rule, "envkit-cve-2026-156561")
            self.assertTrue(all(f.severity == "high" for f in findings))
            findings = scan_envkit_project(root, version="1.0.13")
            self.assertNotIn("envkit-cve-2026-156561",
                             [f.rule for f in findings])
            self.assertTrue(all(f.severity == "medium" for f in findings))

    def test_unparsed_version_and_bad_json_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan_envkit_project(tmp, version="banana")
            self.assertEqual(findings[0].rule, "envkit-version-unparsed")
            self.assertEqual(findings[-1].rule, "envkit-config-not-found")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "envkit.json").write_text("{not json")
            findings = scan_envkit_project(tmp)
            self.assertEqual(findings[0].rule, "envkit-config-unparsed")

    def test_run_audit_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            result = run_audit(listeners=[], env={}, envkit_dirs=[str(root)],
                               envkit_version="1.0.9")
            self.assertEqual(result.verdict, "EXPOSED")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", "--no-sockets", "--no-env",
                             "--envkit-dir", str(root),
                             "--envkit-version", "1.0.9", "--lang", "zh"])
            self.assertEqual(code, 2)
            self.assertIn("CVE-2026-156561", buf.getvalue())


class TestMcpMemoryCveWave(unittest.TestCase):
    def test_old_pin_bind_and_placeholder_key(self):
        findings = scan_mcp_memory_text(
            "mcp-memory-service==11.9.0\n"
            "MCP_SSE_HOST=0.0.0.0\n"
            "MCP_HTTP_HOST=127.0.0.1\n"
            "MCP_API_KEY=change-me-please\n", "cfg")
        rules = [(f.rule, f.severity) for f in findings]
        self.assertIn(("mcp-memory-service-old-version", "high"), rules)
        self.assertIn(("mcp-memory-service-nonloopback-bind", "high"), rules)
        self.assertIn(("mcp-memory-service-placeholder-api-key", "high"), rules)
        self.assertNotIn("change-me-please",
                         " ".join(f.evidence for f in findings))

    def test_safe_pin_and_loopback_clean(self):
        findings = scan_mcp_memory_text(
            "mcp-memory-service>=13.6.0\n"
            "MCP_SSE_HOST=${MCP_SSE_HOST:-127.0.0.1}\n"
            "MCP_API_KEY=${MCP_API_KEY:?set it}\n", "cfg")
        self.assertEqual(findings, [])

    def test_cap_below_safe_line_and_unpinned(self):
        findings = scan_mcp_memory_text(
            "mcp-memory-service<13.0\n", "cfg")
        self.assertEqual(findings[0].severity, "high")
        findings = scan_mcp_memory_text(
            '"args": ["mcp-memory-service"]\n', "mcp.json")
        self.assertEqual(findings[0].rule,
                         "mcp-memory-service-version-unknown")
        self.assertEqual(findings[0].severity, "low")

    def test_project_folder_and_version_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "mcp-memory-service-lite==13.5.0\n")
            (root / "docker-compose.http.yml").write_text(
                "environment:\n  MCP_HTTP_HOST: 0.0.0.0\n")
            findings = scan_mcp_memory_project(root)
            rules = [f.rule for f in findings]
            self.assertIn("mcp-memory-service-old-version", rules)
            self.assertIn("mcp-memory-service-nonloopback-bind", rules)
            self.assertEqual(scan_mcp_memory_project(
                "", version="14.0.0"), [])
            self.assertEqual(scan_mcp_memory_project(
                "", version="banana")[0].severity, "low")
            result = run_audit(listeners=[], env={},
                               mcp_memory_dirs=[str(root)])
            self.assertEqual(result.verdict, "EXPOSED")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", "--no-sockets", "--no-env",
                             "--mcp-memory-dir", str(root),
                             "--lang", "zh"])
            self.assertEqual(code, 2)
            self.assertIn("CVE-2026-157275", buf.getvalue())


    def test_cross_review_regressions(self):
        for text in ("mcp-memory-service~=13.5.0\n",
                     "mcp-memory-service>=13.0.0,<13.6.0\n",
                     'name = "mcp-memory-service"\nversion = "12.0.0"\n'):
            findings = scan_mcp_memory_text(text, "cfg")
            self.assertEqual(findings[0].rule,
                             "mcp-memory-service-old-version", text)
        self.assertEqual(scan_mcp_memory_text(
            "mcp-memory-service~=13.5\n", "cfg"), [])
        self.assertEqual(scan_mcp_memory_text(
            "MCP_SSE_HOST=::1%eth0\n", "cfg"), [])
        findings = scan_mcp_memory_text(
            "MCP_API_KEY=${MCP_API_KEY:=change-me-now}\n", "cfg")
        self.assertEqual(findings[0].rule,
                         "mcp-memory-service-placeholder-api-key")

    def test_missing_folder_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan_mcp_memory_project(tmp)
            self.assertEqual(findings[0].rule,
                             "mcp-memory-service-config-not-found")
            self.assertEqual(findings[0].severity, "info")


if __name__ == "__main__":
    unittest.main()
