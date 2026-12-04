// CLI commands: revlens explain <file> [function], revlens explain-verify, revlens explain-providers.
import { TOOLS } from './tools.js';

export interface CliCommand { name: string; usage: string; summary: string; run(argv: string[]): Promise<number> }

const tool = (n: string) => TOOLS.find((t) => t.name === n)!;

function parse(argv: string[], schema: Record<string, { type: string }>): { input: Record<string, unknown>; rest: string[]; json: boolean } {
  const input: Record<string, unknown> = {};
  const rest: string[] = [];
  let json = false;
  const alias: Record<string, string> = { 'allow-remote': 'allowRemote', 'evidence-only': 'evidenceOnly', 'names-out': 'namesOut', 'ledger': 'ledgerPath', 'base-url': 'baseUrl', 'max-tokens': 'maxTokens', 'timeout': 'timeoutMs', fn: 'function' };
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k]!;
    if (a === '--json') { json = true; continue; }
    if (!a.startsWith('--')) { rest.push(a); continue; }
    const eq = a.indexOf('=');
    let key = eq > 0 ? a.slice(2, eq) : a.slice(2);
    key = alias[key] ?? key;
    const spec = schema[key];
    let val: string | undefined = eq > 0 ? a.slice(eq + 1) : undefined;
    if (val === undefined && spec?.type === 'boolean') { input[key] = true; continue; }
    if (val === undefined) val = argv[++k];
    if (val === undefined) continue;
    input[key] = spec?.type === 'number' ? Number(val) : spec?.type === 'boolean' ? val !== 'false' : val;
  }
  return { input, rest, json };
}

function print(out: unknown, json: boolean): void {
  if (json) { console.log(JSON.stringify(out, null, 2)); return; }
  const o = out as { text?: string; provider?: { kind: string; model?: string; baseUrl?: string }; fallback?: string; namesWritten?: { path: string; functions: number }; ledger?: { path: string; claims: string[]; unknowns: string[] } };
  if (o.text) console.log(o.text);
  if (o.provider) console.log(`\nmodel: ${o.provider.kind}${o.provider.model ? ` ${o.provider.model}` : ''}${o.provider.baseUrl ? ` at ${o.provider.baseUrl}` : ''}`);
  if (o.fallback) console.log(`evidence-only because: ${o.fallback}`);
  if (o.namesWritten) console.log(`names: ${o.namesWritten.functions} renames written to ${o.namesWritten.path} (apply with revlens bridge ghidra_apply_names <file> --names-path <names>)`);
  if (o.ledger) console.log(`ledger: ${o.ledger.claims.length} claims, ${o.ledger.unknowns.length} unknowns recorded in ${o.ledger.path}`);
}

export const CLI_COMMANDS: CliCommand[] = [
  {
    name: 'explain',
    usage: 'revlens explain <file> [function] [--provider ollama|lmstudio|<url>|evidence-only] [--model <id>] [--names-out names.json] [--ledger ledger.json] [--question <text>] [--allow-remote] [--json]',
    summary: 'Explain a function (or the whole file) with a local model; every statement is verified against the bytes',
    async run(argv) {
      if (argv.includes('--help') || argv.includes('-h')) { console.log(`${this.usage}\n\n${tool('explain_function').description}\n\nEnvironment: REVLENS_LLM_PROVIDER, REVLENS_LLM_BASE_URL, REVLENS_LLM_MODEL, REVLENS_LLM_API_KEY (BYOK, needs REVLENS_LLM_ALLOW_REMOTE=1 for non-local URLs).`); return 0; }
      const t = tool('explain_function');
      const { input, rest, json } = parse(argv, { ...t.inputSchema, ...tool('explain_binary').inputSchema });
      input.path ??= rest[0];
      if (input.function === undefined && rest[1]) input.function = rest[1];
      if (!input.path) { console.error(this.usage); return 2; }
      if (!json) input.format = 'text';
      try { print(await (input.function !== undefined ? t : tool('explain_binary')).run(input), json); return 0; }
      catch (e) { console.error(`explain: ${(e as Error).message}`); return 1; }
    },
  },
  {
    name: 'explain-verify',
    usage: 'revlens explain-verify <file> [function] --answer <answer.json|text|@file> [--names-out names.json] [--ledger ledger.json] [--json]',
    summary: 'Check an explanation written by any model against the bytes and flag unsupported claims',
    async run(argv) {
      if (argv.includes('--help') || argv.includes('-h')) { console.log(`${this.usage}\n\n${tool('explain_verify').description}`); return 0; }
      const t = tool('explain_verify');
      const { input, rest, json } = parse(argv, t.inputSchema);
      input.path ??= rest[0];
      if (input.function === undefined && rest[1]) input.function = rest[1];
      const ans = input.answer;
      if (!input.path || typeof ans !== 'string') { console.error(this.usage); return 2; }
      if (ans.startsWith('@')) { const spec = 'node:fs/promises'; const fs = (await import(/* @vite-ignore */ spec)) as { readFile(p: string, e: 'utf8'): Promise<string> }; input.answer = await fs.readFile(ans.slice(1), 'utf8'); }
      if (!json) input.format = 'text';
      try {
        const out = await t.run(input) as { text?: string; verification?: { score: { unsupported: number; partial: number } } };
        print(out, json);
        return 0;
      } catch (e) { console.error(`explain-verify: ${(e as Error).message}`); return 1; }
    },
  },
  {
    name: 'explain-providers',
    usage: 'revlens explain-providers [--json]',
    summary: 'Show which local model servers (Ollama, LM Studio) answer and their models',
    async run(argv) {
      const out = await tool('explain_providers').run({}) as { servers: { provider: string; baseUrl: string; up: boolean; models: string[]; error?: string }[]; hint?: string };
      if (argv.includes('--json')) { console.log(JSON.stringify(out, null, 2)); return 0; }
      for (const s of out.servers) console.log(`${s.up ? 'up  ' : 'down'} ${s.provider.padEnd(9)} ${s.baseUrl}  ${s.up ? s.models.slice(0, 8).join(', ') || '(no models)' : ''}`);
      console.log('ok   evidence-only (no model needed)');
      if (out.hint) console.log(`\n${out.hint}`);
      return 0;
    },
  },
];
