---
title: Explain with a local model
description: Zero-key "explain this function" and rename suggestions with Ollama, LM Studio or an in-browser WebGPU model, where every statement cites RevLens evidence and a verifier checks each citation against the bytes.
order: 9.5
---

# Explain with a local model

`@revlens/explain` asks a language model to explain a function or a whole file, and then refuses to take its word for it. The model only sees short, numbered **evidence facts** that RevLens itself extracted (addresses, file offsets, strings, imports, call sites, constants). It must cite those facts for every statement. A **verifier** then rebuilds the evidence from the file, re-checks every cited fact against the bytes, and flags anything the evidence does not support.

- **Zero keys.** It talks to a model server on your own machine (Ollama, LM Studio, llama.cpp server, vLLM, anything OpenAI compatible on `localhost`), or to a small model that runs in the browser on WebGPU. Bringing your own key for a remote endpoint is possible but off by default.
- **Your file never leaves.** The file is read locally. Only the evidence facts and the pseudo code of the function go into the prompt.
- **No model? Still useful.** The evidence-only explainer writes a short, fully cited explanation straight from the facts. It is the fallback when no model answers, and the baseline a model has to beat.
- **Renames that can be applied.** Accepted rename suggestions come out as a [`revlens/names@1`](sessions-and-write-back.md) file that the write-back bridges apply to Ghidra, IDA and radare2.
- **Ledger ready.** Supported statements can be recorded as byte-bound claims in the [evidence ledger](extras.md), unsupported ones as open unknowns.

## How it works

```mermaid
flowchart LR
  F[file bytes] --> P[evidence pack<br/>E1..En facts with byte checks]
  P --> M{model}
  M -->|Ollama / LM Studio / WebGPU| A[answer JSON<br/>statements + cites]
  M -->|none| H[evidence-only explainer]
  H --> A
  A --> V[verifier]
  F --> V
  V --> R[supported / partly / unsupported<br/>per statement]
  V --> N[revlens/names@1<br/>accepted renames]
  V --> L[evidence ledger<br/>claims and unknowns]
```

### The evidence pack

For a function, the pack holds:

| Fact | Example | Byte check |
| --- | --- | --- |
| `function` | `function check_password at 0x1189 (file offset 0x1189): 18 instructions, 4 basic blocks` | the entry instruction bytes at that offset |
| `call` | `0x11a4: call to strcmp (import) [call 0x1060]` | the call instruction bytes |
| `import` | `imports strcmp` | the parsed import table (whole file) or the name in the file |
| `string` | `0x119b: references string "revlens-secret-key" at 0x2010 (file offset 0x2010)` | the string bytes at that offset |
| `insn` | `0x11c0: constant 0xff (255) in [and eax, 0xff]` and return instructions | the instruction bytes |

For a whole file the pack is built from the RevLens report: format and SHA-256, sections, imports, exports, tagged strings and findings, each with a check (`format-is`, `sha256-is`, `has-section`, `imports-symbol`, `bytes-at`, `contains-string`). These are the same checks as [verify claims](verify-claims.md).

### What the verifier flags

Each statement gets a verdict:

- **supported**: it cites at least one fact, every cited fact still matches the bytes, and every address, quoted string and `name()` it mentions is backed by the evidence.
- **partly supported**: some cited evidence holds, but the statement also says something the evidence does not show (for example a string that is not in the file).
- **unsupported**: no citation, or only citations of facts that do not exist or no longer match.

Problems it reports: `no-citation`, `unknown-citation` (an id that is not in the pack), `evidence-failed` (the bytes changed), `address-not-in-evidence`, `string-not-in-file`, `name-not-in-evidence` (an API or function the evidence does not show), plus warnings such as `citation-mismatch` (it names a fact it did not cite) and `string-not-cited`.

Renames are accepted only when the address is the function or one of its callees, the current name is an auto name (`sub_401000`, `FUN_00101189`, `fcn.00001189`), the new name is a plain identifier, and the reason cites evidence that holds. Renaming a function that already has a real symbol is refused unless you ask for it.

## Command line

```bash
# with Ollama running (ollama serve; ollama pull qwen2.5-coder:1.5b)
revlens explain ./app check_password
revlens explain ./app 0x401a20 --provider lmstudio --model qwen2.5-coder-3b-instruct
revlens explain ./app sub_1189 --names-out app.names.json --ledger app.ledger.json
revlens explain ./app                     # the whole file
revlens explain ./app main --evidence-only

# check an explanation written by any model or person
revlens explain-verify ./app check_password --answer @answer.json

# which local servers answer
revlens explain-providers
```

Then apply the accepted renames:

```bash
revlens bridge ghidra_apply_names ./app --names-path app.names.json
```

### Environment

| Variable | Meaning |
| --- | --- |
| `REVLENS_LLM_PROVIDER` | `ollama`, `lmstudio`, a base URL, or `evidence-only` |
| `REVLENS_LLM_BASE_URL` | server base URL ending in `/v1` |
| `REVLENS_LLM_MODEL` | model id |
| `REVLENS_LLM_API_KEY` | key for a remote endpoint (BYOK). Read from the environment only, never from tool input. |
| `REVLENS_LLM_ALLOW_REMOTE` | `1` to allow a non-local `https` endpoint. Without it only `localhost`, `127.0.0.0/8` and `::1` are allowed. |

Without a provider, RevLens tries Ollama on port 11434, then LM Studio on 1234, and falls back to the evidence-only explainer with a note saying why.

## MCP tools

| Tool | What it does |
| --- | --- |
| `explain_function` | Evidence pack, model (or evidence only), verification, names file, optional ledger |
| `explain_binary` | The same for the whole file, from the RevLens report |
| `explain_evidence` | Just the evidence pack and ready chat messages, to use your own model |
| `explain_verify` | Verify an answer from any model, including the agent's own; the pack is rebuilt from the file, so a forged pack cannot pass |
| `explain_providers` | Which local servers answer and their models |

`explain_evidence` plus `explain_verify` is the zero-setup path for agents: the agent's own model writes the explanation from the facts, and RevLens checks it.

## In the browser

Open a binary in the [disassembler](disassembler.md) tool page, pick a function, and use **Explain with evidence**:

- **Evidence only** works everywhere, instantly.
- **In-browser model** runs Qwen2.5 Coder 0.5B or SmolLM2 360M (both Apache-2.0) on WebGPU through [WebLLM](https://github.com/mlc-ai/web-llm) (Apache-2.0). It is opt in: nothing downloads until you tick the box. The model (about 200 to 300 MB) comes from Hugging Face and the WebLLM model library on GitHub, is kept in the browser's cache storage, and can be removed with one click. Without WebGPU the page says so and offers the other two modes.
- **Local server** sends the prompt to a model server on your machine. Ollama needs `OLLAMA_ORIGINS` set to the site's origin (for example `OLLAMA_ORIGINS=https://aniruddhaadak80.github.io ollama serve`); LM Studio needs CORS turned on in its server tab. Your browser may ask for permission to reach local network devices. Only localhost addresses are accepted.

In every mode the analysis worker rebuilds the evidence and verifies the answer, and you can download the accepted renames as a names file for Ghidra, IDA or radare2.

## Library

```ts
import { explain, buildFunctionPack, verifyAnswer, parseAnswer, toNamesDoc } from '@revlens/explain/node';

const r = await explain({ bytes, function: 'check_password', provider: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434/v1' } });
console.log(r.verification.score);      // { statements, supported, partial, unsupported, ... }
console.log(r.names.functions);         // accepted renames, revlens/names@1

// bring your own model
const pack = await buildFunctionPack(bytes, 'main');
const v = verifyAnswer(bytes, pack, parseAnswer(myModelReply));
```

## Limits

- Small local models are weak reverse engineers. The verifier keeps them honest about evidence, not about reasoning: a statement can cite real facts and still draw a poor conclusion. Read supported statements as "grounded", not "correct".
- The checker matches addresses, quoted strings and `name()` calls. Plain-word claims ("this is a license check") are judged only by whether their citations hold.
- Function packs need a decoder for the architecture (x86, x86-64, AArch64, ARM and Thumb are built in).
