import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_PATH = ROOT / "examples" / "adapters" / "mcp" / "adapter.py"
MCP_DIR = ADAPTER_PATH.parent

SPEC = importlib.util.spec_from_file_location("pca_mcp_adapter", ADAPTER_PATH)
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)


def message(name, arguments, message_id=1):
    return {
        "jsonrpc": "2.0",
        "id": message_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


class McpAdapterTests(unittest.TestCase):
    def test_maps_file_read_and_write(self):
        read = adapter.request_from_mcp(message("fs_read", {"path": "/workspace/a.txt"}, 7))
        self.assertEqual(read["schema"], "pca.request.v1")
        self.assertEqual(
            read["action"],
            {
                "schema": "pca.action.v1",
                "id": "mcp:7",
                "kind": "file.read",
                "target": "/workspace/a.txt",
            },
        )
        write = adapter.request_from_mcp(message("fs_write", {"path": "/etc/hosts"}))
        self.assertEqual(write["action"]["kind"], "file.write")
        self.assertEqual(write["action"]["target"], "/etc/hosts")

    def test_maps_shell_and_network_actions(self):
        shell = adapter.request_from_mcp(message("shell_exec", {"command": "git status"}))
        self.assertEqual(shell["action"]["kind"], "shell.exec")
        self.assertEqual(shell["action"]["target"], "shell")
        self.assertEqual(shell["action"]["attributes"], {"command": "git status"})

        network = adapter.request_from_mcp(message("http_get", {"url": "https://example.com"}))
        self.assertEqual(network["action"]["kind"], "network.request")
        self.assertEqual(network["action"]["target"], "https://example.com")
        self.assertEqual(network["action"]["attributes"], {"method": "GET"})

    def test_request_has_no_context_field(self):
        request = adapter.request_from_mcp(message("fs_read", {"path": "/workspace/a.txt"}))
        self.assertNotIn("context", request)

    def test_rejects_unknown_tool_and_unexpected_arguments(self):
        with self.assertRaises(adapter.AdapterError):
            adapter.request_from_mcp(message("rm", {"path": "/"}))
        with self.assertRaises(adapter.AdapterError):
            adapter.request_from_mcp(message("fs_read", {"path": "/workspace/a", "env": "prod"}))
        with self.assertRaises(adapter.AdapterError):
            adapter.request_from_mcp(message("shell_exec", {"command": "  "}))
        with self.assertRaises(adapter.AdapterError):
            adapter.request_from_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    def test_cli_end_to_end_with_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "mcp-ledger.jsonl")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ADAPTER_PATH),
                    "--policy",
                    str(ROOT / "examples" / "policy.json"),
                    "--context",
                    str(MCP_DIR / "host_context.json"),
                    "--input",
                    str(MCP_DIR / "calls.jsonl"),
                    "--ledger",
                    ledger,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = [json.loads(line) for line in result.stdout.strip().splitlines()]
            self.assertEqual(
                [line.get("effect") for line in lines[:7]],
                ["allow", "deny", "allow", "ask", "ask", "deny", "ask"],
            )
            self.assertEqual(lines[7]["schema"], "pca.error.v1")
            self.assertIn("unmapped MCP tool", lines[7]["error"])

            verify = subprocess.run(
                [sys.executable, "-m", "pca", "verify-ledger", "--ledger", ledger],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            summary = json.loads(verify.stdout)
            self.assertTrue(summary["valid"])
            self.assertEqual(summary["count"], 7)


if __name__ == "__main__":
    unittest.main()
