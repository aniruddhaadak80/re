# @revlens/explain

Zero-key "explain this function" for [RevLens](https://github.com/aniruddhaadak80/re), with citations you can check.

- Builds an **evidence pack** for a native function (entry bytes, call sites, imports, strings with file offsets, constants) or a whole file (format, hash, sections, imports, strings, findings). Every fact carries a byte-level check.
- Asks a **local model** (Ollama, LM Studio, any OpenAI-compatible server on localhost; optional BYOK for a remote https endpoint) to explain it, citing fact ids for every statement. Only the facts and pseudo code are sent, never the file.
- **Verifies** the answer: re-checks each cited fact against the bytes, and flags invented ids, strings that are not in the file, APIs and addresses the evidence does not show.
- Turns accepted **rename suggestions** into a `revlens/names@1` file for Ghidra, IDA and radare2 write-back, and records results in the RevLens **evidence ledger**.
- Works with **no model at all** through the evidence-only explainer.

```bash
revlens explain ./app check_password --names-out app.names.json
revlens explain-verify ./app check_password --answer @answer.json
revlens explain-providers
```

Docs: [Explain with a local model](https://github.com/aniruddhaadak80/re/blob/main/docs/local-llm-explain.md). License: MIT.
