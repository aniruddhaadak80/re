---
title: Local models, the tool router and the agent bench
description: Run RevLens with ten tools or fewer for local models, let revlens_route pick them for the file, and score any MCP client or model on byte-grounded reverse engineering questions.
order: 3.5
---

# Local models, the tool router and the agent bench

RevLens has more than two hundred MCP tools. Frontier models handle that fine. Small local models (7B to 14B parameters, through Ollama, LM Studio or llama.cpp) do not: with hundreds of tool schemas in the prompt they pick the wrong tool, invent arguments, or run out of context before they start. REA, for example, lets you pick tool families ahead of time with `REA_MCP_TOOL_FAMILIES`, or opt in to a hot/cold catalog where the agent discovers more tools by keyword, which needs a client that refreshes its tool list ([REA client configuration](https://github.com/morluto/rea/blob/main/docs/getting-started/client-configuration.md), [discussion of local models and about ten tools](https://github.com/morluto/rea/discussions/3098)). RevLens picks the tools for you, from the file itself, keeps the list inside a fixed budget, and still works with clients that never refresh.

## The local profile

```bash
npx -y @revlens/mcp --profile local          # or REVLENS_MCP_PROFILE=local
revlens mcp --profile local --max-tools 8    # from the CLI, any budget from 5 to 40
revlens mcp --http --profile local           # Streamable HTTP works the same way
```

With `--profile local` the server lists at most `--max-tools` tools (default 10):

- a fixed base of five: `revlens_route`, `analyze_file`, `get_strings`, `verify_claim` and `hexdump`, so the agent can always triage, read strings with offsets and check its claims;
- up to five routed tools that fit the file in front of the agent.

`revlens_route` is the meta tool. The agent calls it with the file path and its goal in plain words:

```json
{ "path": "app.apk", "goal": "which permissions does it ask for" }
```

The router reads the file's magic bytes (an APK renamed to `.bin` is still an APK), falls back to the extension for formats the core does not know by magic, scores every tool's name and description against the goal, and keeps tools that write files, run programs or reach the network out unless the goal pulls them in hard. It then enables the chosen tools, disables the previous ones and sends `notifications/tools/list_changed`, so the client sees a new list that still fits the budget. The answer names each tool, why it was picked and its parameters in one line.

Some clients never refresh their tool list. For them the router also runs a tool directly:

```json
{ "path": "app.apk", "call": "mobile_manifest" }
{ "path": "hello.elf", "call": "x_search_bytes", "args": { "text": "revlens-secret-key" } }
```

`path` is filled in for the called tool when it takes one, the arguments are validated against that tool's schema, and any read-only, offline tool can be called this way, routed or not. Tools that write, execute or reach the network are refused here on purpose: call them directly, so the client can ask you first.

`--file PATH` (or `REVLENS_MCP_FILE`) routes for a file at start, so the very first `tools/list` already fits it. The full profile (the default) keeps every tool and also offers `revlens_route` as a suggestion tool.

| Setting | Flag | Environment | Default |
| --- | --- | --- | --- |
| Profile | `--profile full\|local` | `REVLENS_MCP_PROFILE` | `full` |
| Tool budget (local) | `--max-tools N` | `REVLENS_MCP_MAX_TOOLS` | 10, clamped to 5..40 |
| Route at start | `--file PATH` | `REVLENS_MCP_FILE` | none |

## The agent bench

`revlens eval` ships a small, reproducible benchmark for reverse engineering agents: 18 questions about real files in `samples/` (ELF on x86-64 and AArch64, PE, Mach-O, .NET, BEAM, Lua, Python bytecode, Java class, DEX, APK, SQLite, PCAP, a webpack bundle, jQuery and a GGUF model). Every answer is grounded in bytes: the agent must also cite the file offset where the evidence is.

The answers and offsets were produced without RevLens, with Python's standard library (`struct`, `re`, `sqlite3`, `zipfile`) and the fixture sources. Each task records how in its `reference` field (see `packages/mcp/src/bench-tasks.ts`), and the test suite checks every reference offset against the fixture bytes.

Scoring per task: **1** for a correct answer that cites an offset holding the evidence (the answer text in UTF-8 or UTF-16LE, or the expected header bytes at their fixed offset), **0.5** for a correct answer without valid evidence, **0** otherwise. Exact answers must appear as a whole token, hex answers compare as numbers, and lists compare as sets.

```bash
git clone https://github.com/aniruddhaadak80/re && cd re && npm ci && npm run build
npx revlens eval tasks                    # the questions, without answers
npx revlens eval routing                  # model free: is a tool that can answer advertised?
npx revlens eval run --model qwen2.5:7b   # Ollama on 127.0.0.1:11434 by default
npx revlens eval run --model local-model --base-url http://127.0.0.1:1234/v1   # LM Studio
npx revlens eval score answers.json       # grade answers from any other MCP client
```

`run` talks to any OpenAI compatible chat completions endpoint with tool calling. It starts the RevLens MCP server in process (a fresh one per task, so routing for one task never helps the next), hands the model the advertised tools, follows its tool calls, refreshes the tool list after every `revlens_route` call, and grades the JSON answer it ends with. It logs turns, tool calls, time and token usage when the endpoint reports it. The API key, if the endpoint needs one, is read from `REVLENS_EVAL_API_KEY` (or the variable named by `--api-key-env`). File paths and tool answers go only to the endpoint you name.

`score` takes answers produced any way you like, for example by Claude Code, Codex or Cursor with RevLens or another MCP server attached:

```json
{
  "elf-password": { "answer": "revlens-secret-key", "offset": 1200 },
  "sqlite-tables": { "answer": ["users", "events", "kv"], "offset": 528 },
  "gguf-format": "GGUF"
}
```

## What we measured, and what we did not

`revlens eval routing` is the model-free part, measured on every run of the test suite. For each task it routes with the question as the goal, checks that a tool able to answer is advertised, runs that tool through `revlens_route`, checks its answer holds the expected value, then finds the evidence offset with `x_search_bytes` through the router and grades the result. It knows the answers, so it is a reference that proves the bench is answerable inside the budget, not a model score.

Measured on this repository with `revlens eval routing --json` (RevLens 1.0.0, bench `revlens-agent-bench@1`):

| Profile | Tools at start | Characters of `tools/list` at start | Most tools advertised | Answering tool routed | Answerable within budget | Reference score |
| --- | --- | --- | --- | --- | --- | --- |
| local (budget 10) | 5 | 4,576 | 10 | 18 of 18 | 18 of 18 | 1.0 (18 correct, 18 byte-grounded) |
| full | 204 | 178,432 | 204 | 18 of 18 | 18 of 18 | 1.0 (18 correct, 18 byte-grounded) |

So the local profile starts an agent with about 2.6% of the tool text of the full profile and never shows it more than ten tools, and every bench question can still be answered and grounded inside that budget. Characters are not tokens; divide by roughly four for a token estimate, which depends on the tokenizer.

We have **not** published model scores yet, for RevLens or for anyone else, because we have not run them on hardware we can describe. We also have not run the bench against REA or other servers. The method is open: attach any MCP server to any client, answer the 18 questions, and grade them with `revlens eval score`. If you run it, open a pull request with the model, quantisation, server, profile and the JSON report, and we will add a results table here.

## Why this is different

- The tool list is chosen from the file's bytes and the agent's goal at run time, and it changes as the agent moves between files. There is no family list to maintain, and the list never grows past the budget: routing for a new file swaps tools out as well as in.
- Clients that ignore `list_changed` still work, because the router can run any read-only tool itself.
- The router never becomes a way around confirmations: anything that writes, executes or reaches the network has to be called directly.
- The bench grades evidence, not just answers. A model that guesses the right string without finding it in the file gets half marks.
