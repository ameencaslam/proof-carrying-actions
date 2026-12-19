# MCP `tools/call` adapter example

This example shows how a host can turn MCP-style `tools/call` messages into generic PCA actions and decisions. It lives outside the `pca` package and uses only the Python standard library plus the reference package.

It translates the message shape directly. It does not implement MCP transport, sessions or server discovery.

## Run it

From the repository root:

```sh
python3 examples/adapters/mcp/adapter.py \
  --policy examples/policy.json \
  --context examples/adapters/mcp/host_context.json \
  --input examples/adapters/mcp/calls.jsonl
```

To record receipts and verify them:

```sh
python3 examples/adapters/mcp/adapter.py \
  --policy examples/policy.json \
  --context examples/adapters/mcp/host_context.json \
  --input examples/adapters/mcp/calls.jsonl \
  --ledger /tmp/mcp-decisions.jsonl

python3 -m pca verify-ledger --ledger /tmp/mcp-decisions.jsonl
```

The sample calls use the starter policy and produce:

| Call | PCA kind | Effect |
| --- | --- | --- |
| `fs_read /workspace/notes.md` | `file.read` | `allow` |
| `fs_read /workspace/.env` | `file.read` | `deny` |
| `fs_write /workspace/report.txt` | `file.write` | `allow` |
| `fs_write /etc/hosts` | `file.write` | `ask` |
| `shell_exec "git status"` | `shell.exec` | `ask` |
| `shell_exec "rm -rf /tmp/cache"` | `shell.exec` | `deny` |
| `http_get https://example.com/status` | `network.request` | `ask` |
| `unknown_tool` | none | `pca.error.v1` |

The unknown tool produces an error line and the adapter continues with the next input line.

## Mapping

| MCP tool name | PCA `kind` | Target | Attributes |
| --- | --- | --- | --- |
| `fs_read` | `file.read` | `arguments.path` | none |
| `fs_write` | `file.write` | `arguments.path` | none |
| `shell_exec` | `shell.exec` | `shell` | `command` |
| `http_get` | `network.request` | `arguments.url` | `method: GET` |

Unknown tools, missing arguments and extra unexpected arguments produce `pca.error.v1`. This keeps the adapter from silently dropping details that a policy might need. For real MCP tools, write an explicit mapping for each tool name your host exposes.

## Trust boundary

- **Trusted host context:** `--context` must point to a file written by the trusted host. Never build context from model output, tool arguments or tool metadata. Context carries facts such as `environment` and `actor_role` that the model must not be able to forge.
- **Untrusted input:** the MCP message is treated as untrusted. The adapter only copies whitelisted fields into the action and rejects unknown tools and extra arguments.
- **What PCA does not decide:** the adapter only describes the action. The host still chooses the policy, supplies trusted context and enforces the returned decision. For `ask`, the host must wait for a real human approval before running the tool.
- **No product dependency:** the core `pca` package has no MCP dependency. This example is optional glue that can be copied or replaced.
