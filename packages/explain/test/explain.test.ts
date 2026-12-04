// @revlens/explain against real fixtures (samples/disasm, built from samples/disasm/src/hello.c)
// and a mocked OpenAI-compatible model server on 127.0.0.1. No real model is needed: the mock
// answers like a local model would, including the mistakes the verifier must catch.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http';
import { readFileSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import fc from 'fast-check';
import * as X from '../src/node.ts';
import { validateNames } from '../../bridges/src/names.ts';
import { Ledger } from '../../extras/src/ledger/ledger.ts';

const S = (f: string) => new URL(`../../../samples/disasm/${f}`, import.meta.url).pathname;
const REF = JSON.parse(readFileSync(S('reference.json'), 'utf8')) as Record<string, { functions: Record<string, { addr: number }>; strings: Record<string, number> }>;
const ELF = readFileSync(S('hello-x64.elf'));
const STRIPPED = readFileSync(S('hello-x64-stripped.elf'));
const hx = (n: number) => '0x' + n.toString(16);
const bytesOf = (b: Buffer) => new Uint8Array(b.buffer, b.byteOffset, b.byteLength);

// ---------------- mock model server ----------------
type Script = (prompt: string, body: Record<string, unknown>) => { status?: number; content?: string; raw?: string; delayMs?: number };
let script: Script = () => ({ content: '{}' });
const requests: Record<string, unknown>[] = [];
let server: Server;
let base = '';
let tmp = '';

function factId(prompt: string, re: RegExp): string {
  for (const line of prompt.split('\n')) { const m = /^(E\d+) /.exec(line); if (m && re.test(line)) return m[1]!; }
  throw new Error(`no fact matching ${re} in prompt`);
}

before(async () => {
  tmp = mkdtempSync(join(tmpdir(), 'rl-explain-'));
  server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const send = (status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
    if (req.method === 'GET' && req.url === '/v1/models') return send(200, { object: 'list', data: [{ id: 'nomic-embed-text' }, { id: 'mock-coder:1.5b' }] });
    if (req.method === 'POST' && req.url === '/v1/chat/completions') {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
      requests.push(body);
      const prompt = (body.messages as { content: string }[]).map((m) => m.content).join('\n');
      const r = script(prompt, body);
      if (r.delayMs) await new Promise((ok) => setTimeout(ok, r.delayMs));
      if (r.raw !== undefined) return send(r.status ?? 200, r.raw);
      if (r.status && r.status !== 200) return send(r.status, { error: { message: r.content ?? 'error' } });
      return send(200, { id: 'x', object: 'chat.completion', model: body.model, choices: [{ index: 0, message: { role: 'assistant', content: r.content } }], usage: { prompt_tokens: 10, completion_tokens: 20 } });
    }
    send(404, { error: 'not found' });
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  const a = server.address();
  base = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}/v1`;
});
after(() => { server?.close(); if (tmp) rmSync(tmp, { recursive: true, force: true }); });

const CHECK = REF['hello-x64.elf']!.functions.check_password!.addr;

// ---------------- evidence pack ----------------
test('function pack: every fact is backed by the bytes, strings sit at their real addresses and offsets', async () => {
  const pack = await X.buildFunctionPack(bytesOf(ELF), 'check_password', { name: 'hello-x64.elf' });
  assert.equal(pack.function!.addr, hx(CHECK));
  assert.equal(pack.function!.autoNamed, false);
  const strs = pack.facts.filter((f) => f.kind === 'string');
  for (const s of ['access granted', 'access denied', 'revlens-secret-key']) {
    const f = strs.find((x) => x.value === s);
    assert.ok(f, s);
    assert.equal(f!.addr, hx(REF['hello-x64.elf']!.strings[s]!), `address of ${s}`);
    // independent check: the bytes at the file offset are the string
    assert.equal(ELF.subarray(f!.offset!, f!.offset! + s.length).toString('latin1'), s);
  }
  const calls = pack.facts.filter((f) => f.kind === 'call').map((f) => f.value);
  assert.ok(calls.includes('strcmp') && calls.includes('puts'), calls.join(','));
  for (const f of pack.facts) assert.equal(X.checkFact(bytesOf(ELF), f).ok, true, `${f.id} ${f.text}`);
  assert.ok(pack.context && pack.context.includes('strcmp'), 'pseudo code context');
  // nothing but short facts and pseudo code would go to a model
  const msgs = X.buildMessages(pack);
  const all = msgs.map((m) => m.content).join('\n');
  assert.ok(!all.includes('\u007fELF'));
  assert.ok(all.length < 20_000, `prompt is ${all.length} chars`);
});

test('binary pack from the core report: imports are checked against the parsed import table (PE)', async () => {
  const b = bytesOf(readFileSync(S('hello-x64.exe')));
  const { analyze } = await import('@revlens/core');
  const report = await analyze(b, { name: 'hello-x64.exe' });
  const pack = X.buildBinaryPack(b, report);
  assert.ok(pack.facts.some((f) => f.kind === 'import' && f.check?.kind === 'imports-symbol'));
  for (const f of pack.facts) assert.notEqual(X.checkFact(b, f, report).ok, false, `${f.id} ${f.text}`);
  const v = X.verifyAnswer(b, pack, X.heuristicExplain(pack), { report });
  assert.ok(v.score.statements >= 2);
  assert.equal(v.score.supported, v.score.statements, JSON.stringify(v.statements.filter((s) => s.verdict !== 'supported'), null, 1));
});

test('evidence-only explainer: every statement is supported and cites real facts', async () => {
  const pack = await X.buildFunctionPack(bytesOf(ELF), 'check_password');
  const ans = X.heuristicExplain(pack);
  assert.ok(ans.statements.some((s) => /strcmp/.test(s.text)), 'mentions the comparison');
  const v = X.verifyAnswer(bytesOf(ELF), pack, ans);
  assert.equal(v.score.unsupported, 0);
  assert.equal(v.score.supported, v.score.statements, JSON.stringify(v.statements.filter((s) => s.verdict !== 'supported'), null, 1));
  assert.equal(v.renames.length, 0, 'no renames for a function that has a symbol');
});

// ---------------- model + verifier ----------------
test('mocked local model: good claims verify, invented ids, strings, names and addresses are flagged', async () => {
  script = (prompt) => {
    const granted = factId(prompt, /references string "access granted"/);
    const key = factId(prompt, /references string "revlens-secret-key"/);
    const strcmp = factId(prompt, /call to strcmp/);
    const puts = factId(prompt, /call to puts/);
    return { content: 'Here is my analysis:\n```json\n' + JSON.stringify({
      summary: 'check_password compares its argument with a hard-coded key.',
      statements: [
        { text: `Compares the input with "revlens-secret-key" by calling strcmp().`, cites: [strcmp, key] },
        { text: `Prints "access granted" with puts() when the key matches.`, cites: [puts, granted] },
        { text: 'Sends the password to a server.', cites: ['E99'] },
        { text: `Logs to "evil.example.com" on failure.`, cites: [puts] },
        { text: `Jumps to 0x7fff12345678 to decrypt the key.`, cites: [strcmp] },
        { text: 'Calls CryptDecrypt() first.', cites: [strcmp] },
        { text: 'The function is written in C.' },
      ],
      renames: [{ address: hx(CHECK), name: 'verify_key', reason: 'calls strcmp', cites: [strcmp] }],
      unknowns: ['where the input comes from'],
    }) + '\n```\nHope this helps!' };
  };
  const r = await X.explain({ bytes: bytesOf(ELF), name: 'hello-x64.elf', function: 'check_password', provider: { kind: 'openai-compatible', baseUrl: base } });
  assert.equal(r.provider.model, 'mock-coder:1.5b', 'skips the embedding model');
  const req = requests.at(-1)!;
  assert.equal(req.temperature, 0);
  assert.deepEqual(req.response_format, { type: 'json_object' });
  const v = r.verification;
  const [good1, good2, fake, evil, addr, api, uncited] = v.statements;
  assert.equal(good1!.verdict, 'supported', JSON.stringify(good1!.issues));
  assert.equal(good2!.verdict, 'supported', JSON.stringify(good2!.issues));
  assert.equal(fake!.verdict, 'unsupported');
  assert.ok(fake!.issues.some((i) => i.kind === 'unknown-citation'));
  assert.equal(evil!.verdict, 'partial');
  assert.ok(evil!.issues.some((i) => i.kind === 'string-not-in-file'));
  assert.ok(addr!.issues.some((i) => i.kind === 'address-not-in-evidence'));
  assert.ok(api!.issues.some((i) => i.kind === 'name-not-in-evidence' && /CryptDecrypt/.test(i.detail)));
  assert.equal(uncited!.verdict, 'unsupported');
  assert.ok(uncited!.issues.some((i) => i.kind === 'no-citation'));
  assert.equal(v.score.supported, 2);
  // check_password has a real symbol, so the rename is refused
  assert.equal(v.renames[0]!.accepted, false);
  assert.ok(v.renames[0]!.issues.some((i) => i.kind === 'not-renamable'));
  assert.deepEqual(v.unknowns, ['where the input comes from']);
  assert.match(X.renderVerification(v), /2\/7 statements supported/);
});

test('stripped binary: a cited rename of an auto-named function is accepted and becomes a valid revlens/names@1 file', async () => {
  const pack0 = await X.buildFunctionPack(bytesOf(STRIPPED), hx(CHECK));
  assert.equal(pack0.function!.autoNamed, true, pack0.function!.name);
  script = (prompt) => {
    const strcmp = factId(prompt, /call to strcmp/);
    const granted = factId(prompt, /"access granted"/);
    return { content: JSON.stringify({ summary: 'Password check.', statements: [{ text: 'Compares the argument with strcmp() and prints "access granted" on a match.', cites: [strcmp, granted] }],
      renames: [
        { address: hx(CHECK), name: 'check_password_key', reason: 'compares input with strcmp and prints "access granted"', cites: [strcmp, granted], signature: 'int check_password_key(const char *input)' },
        { address: hx(CHECK), name: 'rm -rf /', reason: 'bad', cites: [strcmp] },
        { address: '0x12', name: 'nowhere', reason: 'not a callee', cites: [strcmp] },
      ] }) };
  };
  const r = await X.explain({ bytes: bytesOf(STRIPPED), function: hx(CHECK), provider: { kind: 'ollama', baseUrl: base, model: 'mock-coder:1.5b' } });
  const [ok, bad, nowhere] = r.verification.renames;
  assert.equal(ok!.accepted, true, JSON.stringify(ok!.issues));
  assert.equal(bad!.accepted, false);
  assert.ok(bad!.issues.some((i) => i.kind === 'bad-name'));
  assert.equal(nowhere!.accepted, false);
  assert.ok(nowhere!.issues.some((i) => i.kind === 'not-renamable'));
  const names = validateNames(r.names);
  assert.equal(names.functions.length, 1);
  assert.equal(names.functions[0]!.address, hx(CHECK));
  assert.equal(names.functions[0]!.name, 'check_password_key');
  assert.equal(names.functions[0]!.signature, 'int check_password_key(const char *input)');
  assert.equal(names.comments[0]!.kind, 'plate');
  assert.match(names.comments[0]!.text, /strcmp/);
});

test('changed bytes: re-verifying an answer against a modified file flags the evidence that moved', async () => {
  const pack = await X.buildFunctionPack(bytesOf(ELF), 'check_password');
  const ans = X.heuristicExplain(pack);
  const f = pack.facts.find((x) => x.kind === 'string' && x.value === 'access granted')!;
  const changed = new Uint8Array(ELF);
  changed[f.offset!] = 'X'.charCodeAt(0);
  const strSt = ans.statements.find((s) => s.cites.includes(f.id))!;
  const v = X.verifyAnswer(changed, pack, { ...ans, statements: [strSt] });
  assert.notEqual(v.statements[0]!.verdict, 'supported');
  assert.ok(v.statements[0]!.issues.some((i) => i.kind === 'evidence-failed'));
  assert.equal(v.score.factsFailed, 1);
});

test('ledger: supported statements become byte-bound claims that re-verify, the rest become unknowns', async () => {
  const pack = await X.buildFunctionPack(bytesOf(ELF), 'check_password');
  const ans = X.heuristicExplain(pack);
  ans.statements.push({ text: 'It also wipes the disk.', cites: [] });
  const v = X.verifyAnswer(bytesOf(ELF), pack, ans);
  const l = new Ledger();
  const rec = X.recordInLedger(l, bytesOf(ELF), pack, v, { path: 'hello-x64.elf' });
  assert.equal(rec.claims.length, v.score.supported);
  assert.equal(rec.unknowns.length, 1);
  const results = await l.verify(async () => bytesOf(ELF));
  assert.ok(results.length >= 1);
  for (const r of results) assert.equal(r.verdict, 'VERIFIED', JSON.stringify(r));
  const back = Ledger.import(JSON.stringify(l.export()));
  assert.equal(back.items().length, rec.claims.length + rec.unknowns.length);
});

test('prompt budget: small context windows get a trimmed prompt that still verifies', async () => {
  const lua = bytesOf(readFileSync(S('lua-x64.elf')));
  const pack = await X.buildFunctionPack(lua, 'luaV_execute');
  const full = X.buildMessages(pack);
  const small = X.buildMessages(pack, 'what does it print?', { maxChars: 3000 });
  const len = (m: X.ChatMessage[]) => m.reduce((n, x) => n + x.content.length, 0);
  assert.ok(len(full) > 6000, `full prompt is ${len(full)} chars`);
  assert.ok(len(small) <= 3200, `trimmed prompt is ${len(small)} chars`);
  assert.match(small[1]!.content, /E1 \[function\] function luaV_execute/);
  assert.match(small[1]!.content, /more facts omitted to fit|trimmed/);
  // a statement citing a fact that was trimmed from the prompt still verifies: the verifier has the whole pack
  const last = pack.facts.at(-1)!;
  assert.equal(X.verifyAnswer(lua, pack, { statements: [{ text: 'Has this fact.', cites: [last.id] }], renames: [], unknowns: [] }).statements[0]!.verdict, 'supported');
  assert.match(small[1]!.content, /what does it print/);
});

// ---------------- parsing ----------------
test('parseAnswer: JSON in fences or prose, alternate keys, and plain text with [E#] citations', () => {
  const a = X.parseAnswer('blah {"statements":[{"claim":"x calls y","citations":"E1, E2"}],"rename":[{"addr":"0x10","newName":"foo","why":"E3 shows it"}]} trailing');
  assert.deepEqual(a.statements[0], { text: 'x calls y', cites: ['E1', 'E2'] });
  assert.deepEqual(a.renames[0], { address: '0x10', name: 'foo', reason: 'E3 shows it', cites: ['E3'] });
  const b = X.parseAnswer('- Calls strcmp [E2].\n- Prints a message (E4, E5).\n- No idea.');
  assert.deepEqual(b.statements.map((s) => s.cites), [['E2'], ['E4', 'E5'], []]);
  const c = X.parseAnswer('{"statements": "not a list"} Calls puts [E1]. Returns 0 [E9].');
  assert.ok(c.statements.length >= 1);
});

test('hostile answers never throw and never verify as supported without real evidence', async () => {
  const pack = await X.buildFunctionPack(bytesOf(ELF), 'check_password');
  const big = '{'.repeat(100_000) + '"statements":' + '['.repeat(50_000);
  assert.doesNotThrow(() => X.parseAnswer(big));
  assert.doesNotThrow(() => X.parseAnswer('\u0000'.repeat(1000)));
  fc.assert(fc.property(fc.string({ maxLength: 400 }), fc.array(fc.string({ maxLength: 6 }), { maxLength: 5 }), (text, cites) => {
    const v = X.verifyAnswer(bytesOf(ELF), pack, { statements: [{ text, cites: cites.filter((c) => !/^E\d+$/.test(c)) }], renames: [{ address: text.slice(0, 20), name: text.slice(0, 30), cites }], unknowns: [] });
    assert.notEqual(v.statements[0]!.verdict, 'supported');
    assert.equal(v.renames[0]!.accepted, false);
  }), { numRuns: 200 });
});

// ---------------- providers ----------------
test('providers: local only by default, remote needs https and an explicit switch, no credentials in URLs', async () => {
  assert.ok(X.isLoopbackUrl('http://localhost:11434/v1'));
  assert.ok(X.isLoopbackUrl('http://127.0.0.2:1/v1'));
  assert.ok(X.isLoopbackUrl('http://[::1]:1234/v1'));
  assert.ok(!X.isLoopbackUrl('http://127.0.0.1.evil.com/v1'));
  assert.ok(!X.isLoopbackUrl('http://localhost@evil.com/v1'));
  assert.throws(() => X.providerFrom({ provider: 'https://api.example.com/v1' }), /not on this machine/);
  assert.throws(() => X.providerFrom({ provider: 'http://api.example.com/v1', allowRemote: true }), /https/);
  assert.throws(() => X.providerFrom({ baseUrl: 'http://user:pw@127.0.0.1:1/v1' }), /credentials/);
  assert.throws(() => X.providerFrom({ baseUrl: 'file:///etc/passwd' }), /http or https/);
  assert.equal(X.providerFrom({ provider: 'https://api.example.com/v1/', allowRemote: true, apiKey: 'k' }).baseUrl, 'https://api.example.com/v1');
  assert.equal(X.providerFrom({ provider: 'ollama' }).baseUrl, 'http://127.0.0.1:11434/v1');
  assert.equal(X.providerFrom({ provider: 'lmstudio' }).baseUrl, 'http://127.0.0.1:1234/v1');
});

test('providers: BYOK key goes in the Authorization header, response_format refusal is retried, slow servers time out', async () => {
  let n = 0;
  script = (_p, body) => { n++; return n === 1 && body.response_format ? { status: 400, content: 'unsupported response_format json_object' } : { content: '{"statements":[]}' }; };
  const seen: string[] = [];
  const spy: typeof fetch = async (url, init) => { seen.push(String((init?.headers as Record<string, string>)?.authorization ?? '')); return fetch(url, init); };
  const r = await X.chat({ kind: 'openai-compatible', baseUrl: base, model: 'm', apiKey: 'sk-test' }, [{ role: 'user', content: 'hi' }], { fetchImpl: spy });
  assert.equal(r.content, '{"statements":[]}');
  assert.equal(n, 2);
  assert.equal(requests.at(-1)!.response_format, undefined);
  assert.ok(seen.every((h) => h === 'Bearer sk-test'));
  script = () => ({ delayMs: 2500, content: '{}' });
  await assert.rejects(X.chat({ kind: 'ollama', baseUrl: base, model: 'm', timeoutMs: 1000 }, [{ role: 'user', content: 'x' }]), /did not answer within/);
  script = () => ({ raw: 'x'.repeat(3 * 1024 * 1024) });
  await assert.rejects(X.chat({ kind: 'ollama', baseUrl: base, model: 'm' }, [{ role: 'user', content: 'x' }]), /larger than/);
});

test('no model server: explain falls back to the evidence-only explainer and says why', async () => {
  const r = await X.explain({ bytes: bytesOf(ELF), function: 'main', provider: { kind: 'ollama', baseUrl: 'http://127.0.0.1:9/v1', timeoutMs: 1500 } });
  assert.equal(r.provider.kind, 'evidence-only');
  assert.match(r.fallback!, /cannot reach|did not answer/);
  assert.ok(r.verification.score.statements >= 2);
  assert.equal(r.verification.score.supported, r.verification.score.statements);
  await assert.rejects(X.explain({ bytes: bytesOf(ELF), function: 'main', fallback: false, provider: { kind: 'ollama', baseUrl: 'http://127.0.0.1:9/v1', timeoutMs: 1500 } }), /cannot reach|did not answer/);
});

// ---------------- tools and CLI ----------------
test('tools: explain_function writes names and ledger files; explain_verify checks any answer; explain_evidence feeds your own model', async () => {
  const names = join(tmp, 'names.json');
  const ledger = join(tmp, 'ledger.json');
  script = (prompt) => ({ content: JSON.stringify({ statements: [{ text: 'Calls strcmp().', cites: [factId(prompt, /call to strcmp/)] }], renames: [{ address: hx(CHECK), name: 'pw_check', reason: 'strcmp', cites: [factId(prompt, /call to strcmp/)] }] }) });
  const tool = (n: string) => X.TOOLS.find((t) => t.name === n)!;
  const out = await tool('explain_function').run({ path: S('hello-x64-stripped.elf'), function: hx(CHECK), baseUrl: base, model: 'mock-coder:1.5b', namesOut: names, ledgerPath: ledger }) as { namesWritten: { functions: number }; ledger: { claims: string[] }; verification: { score: { supported: number } } };
  assert.equal(out.verification.score.supported, 1);
  assert.equal(out.namesWritten.functions, 1);
  assert.equal(validateNames(readFileSync(names, 'utf8')).functions[0]!.name, 'pw_check');
  assert.ok(existsSync(ledger));
  assert.equal(Ledger.import(readFileSync(ledger, 'utf8')).items().filter((i) => i.kind === 'claim').length, 1);

  const ev = await tool('explain_evidence').run({ path: S('hello-x64.elf'), function: 'check_password' }) as { pack: X.EvidencePack; messages: X.ChatMessage[] };
  const strcmp = ev.pack.facts.find((f) => f.kind === 'call' && f.value === 'strcmp')!.id;
  const ver = await tool('explain_verify').run({ path: S('hello-x64.elf'), function: 'check_password', answer: `- Calls strcmp() to compare [${strcmp}].\n- Opens a socket [E1].` }) as { verification: X.Verification };
  assert.equal(ver.verification.statements[0]!.verdict, 'supported');
  assert.notEqual(ver.verification.statements[1]!.verdict, 'supported');
  assert.ok(ver.verification.statements[1]!.issues.some((i) => i.kind === 'capability-not-in-evidence'));
  assert.ok(ev.messages[1]!.content.includes(strcmp));

  const bin = await tool('explain_binary').run({ path: S('hello-x64.exe'), evidenceOnly: true, format: 'text' }) as { text: string; provider: { kind: string } };
  assert.equal(bin.provider.kind, 'evidence-only');
  assert.match(bin.text, /statements supported by byte evidence/);
  await assert.rejects(tool('explain_function').run({ path: S('hello-x64.elf') }), /function is required/);
});

test('CLI: revlens explain --evidence-only and explain-verify print verified text', async () => {
  const cmd = (n: string) => X.CLI_COMMANDS.find((c) => c.name === n)!;
  const lines: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => { lines.push(a.join(' ')); };
  try {
    assert.equal(await cmd('explain').run([S('hello-x64.elf'), 'check_password', '--evidence-only']), 0);
    assert.equal(await cmd('explain-verify').run([S('hello-x64.elf'), 'check_password', '--answer', 'Calls nothing useful.']), 0);
  } finally { console.log = log; }
  const text = lines.join('\n');
  assert.match(text, /Explanation of check_password/);
  assert.match(text, /OK .*strcmp/);
  assert.match(text, /XX Calls nothing useful/);
});
