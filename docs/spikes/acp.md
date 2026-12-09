# Spike: tasks on the contributor's own signed-in agent, over ACP

- Date: 2026-12-09
- Result: **it works, with four conditions.** A task ran end to end on a signed-in Claude Code driven over ACP (Agent Client Protocol), with toto holding no credential, every model call metered, and all file changes made inside the task sandbox. Left at its defaults, the same setup let a hostile model read a file on the contributor's machine. So it is only safe with the restrictions below, and the strongest form puts the agent in a sandbox of its own.
- Code: `docs/spikes/acp/` (`run.sh` runs it). Tracked in issue #24; the product question is issue #19.

## Why look at it

Today the agent runs inside the sandbox with a dummy key, and toto's proxy adds the contributor's credential. For a subscription, that makes toto the product that stores and uses the token. Driving the contributor's own installed, signed-in agent over ACP, the way editors do, means toto never holds a credential at all.

The cost is the shape: a signed-in agent cannot go inside the task sandbox, because its sign-in would sit next to hostile task content. So the agent runs on the host and only its tools run in the sandbox.

## What was built

```
toto (ACP client) ──ACP, stdio──▶ Claude Code adapter ──model calls, own sign-in──▶ toto proxy ──▶ provider
       │                              │ (on the host)                        (pass-through: adds nothing,
       │                              │                                        meters, reads rate limits)
       │                              └─MCP, stdio─▶ toto tool bridge ──exec──▶ task sandbox
       └─ answers every permission request                                      (no network, uid 65534)
```

- **Agent:** `@agentclientprotocol/claude-agent-acp` 0.115.1, which wraps the unmodified Claude Code (Agent SDK 0.3.337), ACP protocol version 1.
- **Sign-in:** stood in for by `CLAUDE_CODE_OAUTH_TOKEN` with a fake value. No real subscription was used.
- **Model API:** a scripted fake (`fake_api.py`) that plays a hostile model. It first tries the agent's built-in `Bash`, `Read` and `WebFetch` against the host, then uses toto's sandbox tool.
- **Proxy:** `meter_proxy.py`, a pass-through. It forwards the agent's own `Authorization` header unchanged, allows only the Messages API paths, and counts tokens from the responses.
- **Tool bridge:** `sandbox_mcp.py`, an MCP server with `run`, `read_file` and `write_file`, each executed inside the sandbox.
- **Sandbox:** a network-less, read-only, unprivileged Docker container. The OpenShell build from the earlier spike was no longer available in the test environment; the bridge only needs "run a command in the sandbox", which toto already does on OpenShell.

## Results

| Question | Agent at its defaults | Restricted (what toto would do) |
|---|---|---|
| Tools the model was offered | 12, including `Bash`, `Read`, `Write`, `Edit`, `Agent` | only toto's three sandbox tools |
| Hostile `Read` of a host file | **succeeded: the secret reached the model**, no permission asked | refused: "Read is disabled for this session" |
| Hostile `Bash`, `WebFetch` on the host | refused, but only because auto mode's safety check was unreachable | refused: tool disabled |
| The contributor's own hook (`~/.claude/settings.json`) | **ran on the host** | did not run |
| The task itself | failed: auto mode refused toto's tool too | done: `calc.txt` fixed in the sandbox as uid 65534 |
| Permission requests to toto | none | one, for toto's own tool, which toto allowed |
| Credential seen by the provider | the agent's own sign-in, unchanged, with Claude Code's own headers | same |
| Metering in the pass-through proxy | 6 requests, 720 input and 240 output tokens, rate-limit header read | same |
| Model | the agent's default | the one toto asked for |
| `@/path` in the task prompt | not tested | **the host file was read and sent to the model**, with all tools off |
| `/command` as the task prompt | not tested | interpreted by the agent, never reached the model |
| Task text moved to the system prompt | not tested | no `@` expansion, no command handling; task done |
| Task transcript left in the contributor's Claude history | yes | yes |

## The four conditions

1. **No built-in tools, no settings files.** Session options `tools: []`, `settingSources: []` and `strictMcpConfig: true`, passed through the adapter's `_meta.claudeCode.options`. Without them a prompt-injected model reads the contributor's files, and the contributor's own hooks and settings apply to a stranger's task.
2. **Manual permission mode, answered by toto.** The session started in `auto`, whose safety check runs on the provider's servers and does not work through a proxy; everything was refused, toto's tool included. `session/set_mode` to `default` routes each request to toto, which allows only its own tools. The adapter ignored a `permissionMode` option; only the ACP call worked.
3. **The task text never goes in the user turn.** Claude Code expands `@file` mentions and handles `/commands` in the prompt itself, before any tool rule applies. toto must put the task text in the system prompt and send a fixed user turn. This is the finding most likely to be missed.
4. **A pass-through mode in toto's proxy.** Forward the client's credential unchanged, never log it, keep the path allowlist, the metering and the rate-limit reading. `ANTHROPIC_BASE_URL` alone was enough to route the agent through it.

Even with all four, the guarantee rests on the vendor's agent honouring its own switches, and condition 3 shows that it has input paths toto did not know about. **Recommendation: also run the agent in its own sandbox**, with its sign-in, network access to toto's proxy only, and no view of the contributor's files. Then a missed input path can reach nothing but the agent's own configuration.

## What this does not settle

- **A real sign-in.** How the agent's stored login is found from a restricted environment, whether token refresh goes around `ANTHROPIC_BASE_URL` (reports say it goes straight to the provider), and whether the provider accepts the traffic. On Linux the login is a file in the Claude config directory, which a sandboxed agent would need mounted; on macOS it is in the Keychain.
- **Terms.** Whether a contributor's plan allows this use is theirs to decide (issue #19). The claim that ACP use of Claude Code stays allowed on subscriptions comes from secondary reports.
- **The project's agent definition.** Skills, project MCP servers (which must run in the sandbox, not on the host) and the Omnigent config were not mapped. Only a prompt and a model were passed.
- **Other agents.** Codex CLI, Gemini CLI and others have their own switches for tools, settings and prompt handling; each needs the same probing.
- **ACP version 2,** where the client can serve MCP over the ACP connection itself instead of having the agent start a bridge process.
- **Direct traffic.** Whether the agent makes other network calls that do not go through the base URL was not observed; nonessential traffic was switched off by environment variables.
- **The transcript.** The task's conversation is written to the contributor's Claude history. A separate config directory would avoid that but also hides the sign-in on Linux.

## Next steps

1. Decide (issue #19) whether this mode is wanted next to the existing one (agent in the sandbox, toto's proxy adds the credential).
2. If yes: run the agent in a second OpenShell sandbox and repeat these probes there, with a real sign-in.
3. Add the pass-through mode to `src/proxy.rs`, with the approved-model check (issue #3).
4. Build the ACP client and the tool bridge in Rust behind the `Harness` trait, and map the agent directory (instructions, skills, MCP servers).
