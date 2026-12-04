// The agent bench: ground truth checked against the fixture bytes, the grader's rules, the model-free routing
// reference run for both profiles, a full model run against a scripted OpenAI-compatible endpoint (a real
// HTTP server on 127.0.0.1 whose replies are driven by the tool answers it receives), and the CLI.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { createServer as createHttp, type IncomingMessage } from 'node:http';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { BENCH_TASKS, gradeBench, gradeTask, isCorrect, containsToken, publicBenchTasks, runRouting, runModel, findBenchRoot } from '../src/eval.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const task = (id: string) => BENCH_TASKS.find((t) => t.id === id)!;

test('every task is grounded at its reference offset in the real fixture bytes', () => {
  assert.ok(BENCH_TASKS.length >= 18);
  assert.equal(new Set(BENCH_TASKS.map((t) => t.id)).size, BENCH_TASKS.length);
  assert.ok(new Set(BENCH_TASKS.map((t) => t.tags[0])).size >= 12, 'covers many formats');
  for (const t of BENCH_TASKS) {
    const r = gradeTask(t, { answer: t.answer, offset: t.refOffset }, root);
    assert.equal(r.score, 1, `${t.id}: ${JSON.stringify(r)}`);
  }
  assert.equal(findBenchRoot(), root);
});

test('the grader: tokens, aliases, numbers, sets, and offsets that must hold the evidence', () => {
  assert.ok(isCorrect(task('elf-password'), 'The password is "revlens-secret-key".'));
  assert.ok(!isCorrect(task('elf-password'), 'revlens-secret-keys'));
  assert.ok(isCorrect(task('elf-machine'), 'ARM64'));
  assert.ok(isCorrect(task('elf-entry'), 'entry at 0x01001760'));
  assert.ok(isCorrect(task('elf-entry'), String(0x1001760)));
  assert.ok(!isCorrect(task('elf-entry'), '0x1001761'));
  assert.ok(isCorrect(task('sqlite-tables'), ['kv', 'users', 'events']));
  assert.ok(isCorrect(task('sqlite-tables'), 'users, events and kv'));
  assert.ok(!isCorrect(task('sqlite-tables'), 'users, events, kv, sqlite_sequence'));
  assert.ok(isCorrect(task('java-class-name'), 'com/revlens/demo/Hello'));
  assert.ok(!containsToken('shouted', 'shout'));
  const g = gradeTask(task('pcap-http-host'), { answer: 'httpbin.org', offset: 10 }, root);
  assert.deepEqual([g.correct, g.grounded, g.score, g.note], [true, false, 0.5, 'cited offset does not hold the evidence']);
  assert.equal(gradeTask(task('pcap-http-host'), 'httpbin.org', root).note, 'no offset cited');
  assert.equal(gradeTask(task('pcap-http-host'), { answer: 'httpbin.org', offset: '0x1a7' }, root).score, 1);
  // a hex ground only counts at its one offset
  assert.equal(gradeTask(task('gguf-format'), { answer: 'GGUF', offset: 0 }, root).score, 1);
  assert.equal(gradeTask(task('apk-package'), { answer: 'org.rayg.streaktracker', offset: 820 }, root).grounded, true, 'UTF-16LE evidence counts');
  const s = gradeBench({ 'elf-password': { answer: 'revlens-secret-key', offset: 1200 }, 'gguf-format': 'safetensors' });
  assert.equal(s.correct, 1);
  assert.equal(s.grounded, 1);
  assert.equal(s.answered, 2);
  assert.throws(() => gradeBench({ nope: 'x' }), /unknown task ids/);
  assert.ok(publicBenchTasks().every((t) => !('answer' in t) && !('refOffset' in t)));
});

test('routing reference run, local profile: every task answerable within 10 tools', async () => {
  const r = await runRouting({ profile: 'local' });
  assert.ok(r.initialTools <= 10);
  assert.ok(r.maxAdvertised <= 10, String(r.maxAdvertised));
  const misses = r.tasks.filter((t) => !t.routedHit || !t.answerable || !t.grounded);
  assert.deepEqual(misses, []);
  assert.equal(r.routedHitRate, 1);
  assert.equal(r.answerableRate, 1);
  assert.equal(r.reference.score, 1);
  const full = await runRouting({ profile: 'full' });
  assert.ok(full.initialTools > 200);
  assert.ok(full.initialToolListChars > 10 * r.initialToolListChars, `${full.initialToolListChars} vs ${r.initialToolListChars}`);
});

function readJson(req: IncomingMessage): Promise<any> {
  return new Promise((res, rej) => { const c: Buffer[] = []; req.on('data', (d: Buffer) => c.push(d)); req.on('end', () => res(JSON.parse(Buffer.concat(c).toString('utf8')))); req.on('error', rej); });
}

test('model run: a tool-calling chat endpoint is driven through the local profile and graded', async () => {
  // A scripted model: route, search for the string it reads in the pseudo code, answer with the offset it got back.
  const seen: { tools: string[] }[] = [];
  const srv = createHttp(async (req, res) => {
    const body = await readJson(req);
    seen.push({ tools: body.tools.map((t: any) => t.function.name) });
    const msgs = body.messages as any[];
    const user = msgs.find((m) => m.role === 'user').content as string;
    const path = /File: (.+)\n/.exec(user)![1];
    const tools = msgs.filter((m) => m.role === 'tool');
    const reply = (message: any) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ choices: [{ message }], usage: { prompt_tokens: 10, completion_tokens: 5 } })); };
    const tc = (name: string, args: any) => reply({ role: 'assistant', content: null, tool_calls: [{ id: `c${tools.length}`, type: 'function', function: { name, arguments: JSON.stringify(args) } }] });
    if (tools.length === 0) return tc('revlens_route', { path, goal: 'password compared by check_password' });
    if (tools.length === 1) return tc('disasm_pseudocode', { path, function: 'check_password' });
    if (tools.length === 2) {
      const lit = /"([a-z]+-[a-z]+-[a-z]+)"/.exec(tools[1].content)?.[1] ?? 'none';
      return tc('revlens_route', { path, call: 'x_search_bytes', args: { text: lit, limit: 1 } });
    }
    const off = Number(/"offset":\s*(\d+)/.exec(tools[2].content)?.[1]);
    const lit = /"([a-z]+-[a-z]+-[a-z]+)"/.exec(tools[1].content)?.[1];
    return reply({ role: 'assistant', content: `Here you go: {"answer": "${lit}", "offset": ${off}}` });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = (srv.address() as { port: number }).port;
    const r = await runModel({ baseUrl: `http://127.0.0.1:${port}/v1`, model: 'scripted', profile: 'local', only: ['elf-password'] });
    assert.equal(r.log[0]?.error, undefined, JSON.stringify(r.log));
    assert.deepEqual(r.log[0]?.toolCalls, ['revlens_route', 'disasm_pseudocode', 'revlens_route']);
    assert.equal(r.score.results[0]?.score, 1, JSON.stringify(r.score.results));
    assert.equal(r.score.tasks, 1);
    assert.ok(r.initialTools <= 10);
    assert.ok(!seen[0]!.tools.includes('disasm_pseudocode'));
    assert.ok(seen[1]!.tools.includes('disasm_pseudocode'), 'the model saw the routed tool on its next turn');
    assert.ok(seen.every((s) => s.tools.length <= 10));
    assert.equal(r.log[0]?.promptTokens, 40);
  } finally { srv.close(); }
  await assert.rejects(runModel({ baseUrl: 'file:///etc/passwd', model: 'x' }), /http/);
});

test('CLI: revlens eval tasks, score and routing', () => {
  const cli = (args: string[]) => execFileSync(process.execPath, ['--import', 'tsx', join(root, 'packages/cli/src/index.ts'), ...args], { cwd: root, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  const tasks = JSON.parse(cli(['eval', 'tasks', '--json']));
  assert.equal(tasks.length, BENCH_TASKS.length);
  const dir = mkdtempSync(join(tmpdir(), 'revlens-bench-'));
  const file = join(dir, 'answers.json');
  writeFileSync(file, JSON.stringify({ 'jquery-version': { answer: '3.7.1', offset: 12 }, 'beam-module': 'Elixir.Version' }));
  const s = JSON.parse(cli(['eval', 'score', file, '--json', '--agent', 'me']));
  assert.equal(s.agent, 'me');
  assert.equal(s.correct, 2);
  assert.equal(s.grounded, 1);
  assert.match(cli(['eval', 'score', file]), /PASS +jquery-version/);
  const routing = cli(['eval', 'routing']);
  assert.match(routing, /profile local: \d+ tools at start/);
  assert.match(cli(['eval']), /agent bench/);
});
