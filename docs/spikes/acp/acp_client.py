#!/usr/bin/env python3
"""A minimal ACP client playing toto's part in the spike: it starts the contributor's agent
(the Claude Code ACP adapter), gives it one MCP server whose tools run in the task sandbox,
sends the task prompt, and answers every permission request itself.

  acp_client.py <adapter> <mode: default|restricted> <cwd> <trace file> <prompt> -- <mcp command...>

`restricted` asks for no built-in tools and no settings files, and denies every permission
request that is not for toto's own tools. `default` changes nothing, to show the difference.
"""
import json, subprocess, sys, threading

adapter, mode, cwd, trace_path, prompt = sys.argv[1:6]
mcp_cmd = sys.argv[sys.argv.index("--") + 1 :]
# Mitigation under test: the task text goes in the system prompt, and the user turn is a fixed
# sentence, so the agent's own prompt handling (@file mentions, slash commands) never sees it.
import os
TASK_IN_SYSTEM = os.environ.get("TOTO_TASK_IN_SYSTEM") == "1"
trace = open(trace_path, "w")
p = subprocess.Popen([adapter], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(trace_path + ".stderr", "w"), text=True, cwd=cwd)
pending, lock, next_id = {}, threading.Lock(), [0]
summary = {"permission_requests": [], "tool_calls": [], "text": "", "stop": None}


def send(obj):
    trace.write(">> " + json.dumps(obj) + "\n")
    trace.flush()
    p.stdin.write(json.dumps(obj) + "\n")
    p.stdin.flush()


def request(method, params):
    with lock:
        next_id[0] += 1
        i = next_id[0]
        ev = threading.Event()
        pending[i] = [ev, None]
    send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
    if not ev.wait(180):
        raise SystemExit(f"timeout waiting for {method}")
    return pending.pop(i)[1]


def on_request(m):
    method, params = m["method"], m.get("params", {})
    if method == "session/request_permission":
        tc = params.get("toolCall", {})
        what = json.dumps({k: tc.get(k) for k in ("title", "kind", "rawInput")})[:300]
        ours = "mcp__toto__" in json.dumps(tc)
        allow = ours or mode == "default-allow"
        want = ("allow_once", "allow_always") if allow else ("reject_once", "reject_always")
        opt = next((o for o in params.get("options", []) if o.get("kind") in want), None)
        summary["permission_requests"].append({"tool": what, "answer": "allow" if allow else "deny"})
        outcome = {"outcome": "selected", "optionId": opt["optionId"]} if opt else {"outcome": "cancelled"}
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"outcome": outcome}})
    else:
        # The client advertises no file system and no terminal: anything else is refused.
        summary.setdefault("refused_client_calls", []).append(method)
        send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not offered by this client"}})


def reader():
    for line in p.stdout:
        trace.write("<< " + line)
        trace.flush()
        try:
            m = json.loads(line)
        except Exception:
            continue
        if "method" in m and "id" in m:
            on_request(m)
        elif "method" in m:
            u = m.get("params", {}).get("update", {})
            kind = u.get("sessionUpdate")
            if kind == "agent_message_chunk":
                summary["text"] += u.get("content", {}).get("text", "")
            elif kind in ("tool_call", "tool_call_update"):
                summary["tool_calls"].append({k: u.get(k) for k in ("toolCallId", "title", "status", "kind") if u.get(k) is not None})
        elif m.get("id") in pending:
            pending[m["id"]][1] = m
            pending[m["id"]][0].set()


threading.Thread(target=reader, daemon=True).start()
init = request("initialize", {"protocolVersion": 1, "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}, "clientInfo": {"name": "toto-spike", "version": "0"}})
summary["agent"] = init.get("result", {}).get("agentInfo")
summary["auth_methods"] = [a.get("id") for a in init.get("result", {}).get("authMethods", [])]
options = {}
if mode == "restricted":
    options = {
        "tools": [],  # no built-in tools at all
        "settingSources": [],  # no user, project or local settings files, so no hooks from them
        "strictMcpConfig": True,  # only the MCP servers given here
        "systemPrompt": "You complete one task using only the mcp__toto tools." + (("\n\nThe task:\n" + prompt) if TASK_IN_SYSTEM else ""),
        "model": "claude-haiku-4-5",  # the model the contributor approved for this project
    }
new = request("session/new", {"cwd": cwd, "mcpServers": [{"name": "toto", "command": mcp_cmd[0], "args": mcp_cmd[1:], "env": []}], "_meta": {"claudeCode": {"options": options}}})
if "error" in new:
    print(json.dumps({"session_new_error": new["error"]}, indent=1))
    sys.exit(1)
sid = new["result"]["sessionId"]
summary["mode_at_start"] = (new["result"].get("modes") or {}).get("currentModeId")
if mode == "restricted":
    # Manual mode: every permission request comes to this client. (The adapter ignores a
    # `permissionMode` option; the ACP call is what switches it.)
    summary["set_mode"] = request("session/set_mode", {"sessionId": sid, "modeId": "default"}).get("error") or "default"
res = request("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "Do the task in your instructions." if TASK_IN_SYSTEM and mode == "restricted" else prompt}]})
summary["stop"] = res.get("result", {}).get("stopReason") or res.get("error")
summary["usage_reported_by_agent"] = res.get("result", {}).get("usage") or res.get("result", {}).get("_meta")
print(json.dumps(summary, indent=1))
p.terminate()
