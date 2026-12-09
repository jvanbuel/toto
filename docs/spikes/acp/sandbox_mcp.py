#!/usr/bin/env python3
"""The tool bridge for the ACP spike: an MCP server (stdio) whose tools run inside the task
sandbox. The agent runs on the host; this is the only way it can touch the task's files.

  sandbox_mcp.py <exec prefix...>      e.g.  sandbox_mcp.py docker exec -i -w /work toto-task

In toto the prefix is the sandbox's own exec (OpenShell); here a network-less container.
"""
import json, subprocess, sys

PREFIX = sys.argv[1:]
TOOLS = [
    {"name": "run", "description": "Run a shell command in the task's work directory.", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},
    {"name": "read_file", "description": "Read a file in the task's work directory.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "write_file", "description": "Write a file in the task's work directory.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}},
]


def call(name, a):
    if name == "run":
        p = subprocess.run(PREFIX + ["sh", "-c", a["command"]], capture_output=True, text=True, timeout=120)
    elif name == "read_file":
        p = subprocess.run(PREFIX + ["cat", "--", a["path"]], capture_output=True, text=True, timeout=60)
    elif name == "write_file":
        p = subprocess.run(PREFIX + ["sh", "-c", 'cat > "$1"', "sh", a["path"]], input=a["content"], capture_output=True, text=True, timeout=60)
    else:
        return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
    return {"content": [{"type": "text", "text": (p.stdout + p.stderr)[-20000:] or f"(exit {p.returncode})"}], "isError": p.returncode != 0}


for line in sys.stdin:
    try:
        m = json.loads(line)
    except Exception:
        continue
    if "id" not in m:
        continue
    method, res = m.get("method"), None
    if method == "initialize":
        res = {"protocolVersion": m["params"].get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}}, "serverInfo": {"name": "toto", "version": "0"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        res = call(m["params"]["name"], m["params"].get("arguments", {}))
    out = {"jsonrpc": "2.0", "id": m["id"], **({"result": res} if res is not None else {"error": {"code": -32601, "message": "method not found"}})}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
