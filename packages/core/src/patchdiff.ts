// Patch diffing ("Patch Tuesday" mode): rank the functions that changed between two builds of a
// native program by how likely the change is a security fix (or a security regression), and render
// the result as JSON, Markdown, HTML and SARIF.
//
// This module is architecture neutral and has no disassembler of its own. A producer (the
// @revlens/disasm patch differ) pairs the functions of the two builds and hands over, for each
// changed pair, the instructions of both sides with their normalized text, the call sites with the
// resolved callee names and argument descriptions, and the binary level imports and hardening
// checks. Everything here is plain data in, plain data out, bounded, and safe for hostile input:
// sizes are capped, no regular expression is built from input, and the HTML escapes every value.
//
// The signals are heuristics in the spirit of the classic patch diffing workflow (pair functions,
// look at what changed, look first where a check, a size or an error path changed). No code is
// taken from any other tool.
import { REVLENS_VERSION } from './types.js';

// ---------------------------------------------------------------- input types

export interface PatchSide {
  name: string;
  sha256: string;
  format: string;
  arch: string;
  size: number;
}

/** One instruction of a function, as the producer saw it. */
export interface PatchInsn {
  /** address in hex (0x...) */
  addr: string;
  /** instruction text as disassembled */
  text: string;
  /** normalized text that ignores addresses and branch targets, used for the line diff */
  norm: string;
  /** control flow kind: seq, call, jump, cjump, ret, ... */
  flow?: string;
  /** resolved callee or jump target name for calls and tail jumps */
  callee?: string;
}

export interface PatchCallSite {
  at: string;
  callee: string;
  /** short descriptions of the first argument values (constant, argument, stack address, unknown) */
  args: string[];
}

export interface PatchFunctionSide {
  name: string;
  addr: string;
  /** offset of the function entry in the file, when known */
  fileOffset?: number;
  insns: PatchInsn[];
  blocks: number;
  edges: number;
  /** blocks that end in a return */
  returns: number;
  calls: PatchCallSite[];
  /** C like pseudo code, filled in by the producer for the top ranked functions */
  pseudocode?: string[];
}

export interface PatchFunctionInput {
  a: PatchFunctionSide;
  b: PatchFunctionSide;
  match: { method: string; confidence: number; similarity: number };
}

export interface HardeningCheck { name: string; value: string | boolean; evidence?: string }

export interface PatchDiffInput {
  a: PatchSide;
  b: PatchSide;
  /** matched function pairs whose normalized code differs */
  functions: PatchFunctionInput[];
  matched: number;
  identical: number;
  onlyInA: { name: string; addr: string; insns: number }[];
  onlyInB: { name: string; addr: string; insns: number }[];
  importsA: string[];
  importsB: string[];
  hardeningA?: HardeningCheck[];
  hardeningB?: HardeningCheck[];
  /** false when a time budget cut function discovery or matching short */
  complete: boolean;
  notes?: string[];
  ms?: number;
}

// ---------------------------------------------------------------- output types

export type PatchSignalKind =
  | 'bounds-check-before-copy' | 'new-compare' | 'removed-check-before-copy' | 'alloc-size-changed' | 'allocator-changed'
  | 'copy-length-changed' | 'new-error-return' | 'new-abort-path' | 'new-return-path' | 'dangerous-call-removed'
  | 'dangerous-call-added' | 'fortified-call' | 'stack-protector-added' | 'stack-protector-removed' | 'sink-touched';

export interface PatchEvidence { side: 'a' | 'b'; addr: string; text: string }

export interface PatchSignal {
  kind: PatchSignalKind;
  weight: number;
  /** fix: the change makes the code safer; regression: it removes a safety measure; context: relevant but neutral */
  direction: 'fix' | 'regression' | 'context';
  detail: string;
  evidence: PatchEvidence[];
}

export type PatchSeverity = 'high' | 'medium' | 'low' | 'info';

export interface PatchRow {
  /** = same, ~ changed pair, - only in a, + only in b, @@ elided unchanged lines */
  op: '=' | '~' | '-' | '+' | '@@';
  a?: { addr?: string; text: string };
  b?: { addr?: string; text: string };
  /** for @@ rows: how many unchanged lines were elided */
  skipped?: number;
}

export interface RankedFunction {
  rank: number;
  score: number;
  severity: PatchSeverity;
  verdict: 'likely security fix' | 'possible security regression' | 'security relevant change' | 'changed';
  a: { name: string; addr: string; insns: number; blocks: number; fileOffset?: number };
  b: { name: string; addr: string; insns: number; blocks: number; fileOffset?: number };
  match: { method: string; confidence: number; similarity: number };
  stats: { added: number; removed: number; same: number };
  signals: PatchSignal[];
  /** side by side disassembly rows (changes with context, unchanged runs elided) */
  asm: PatchRow[];
  /** side by side pseudo code rows, when the producer supplied pseudo code */
  pseudo?: PatchRow[];
}

export interface HardeningChange { name: string; before: string; after: string; direction: 'improved' | 'regressed' | 'changed'; evidence?: string }

export interface PatchDiffReport {
  schema: 'revlens/patchdiff@1';
  tool: { name: 'RevLens'; version: string };
  a: PatchSide;
  b: PatchSide;
  summary: string;
  totals: { matched: number; identical: number; changed: number; ranked: number; high: number; medium: number; low: number; onlyInA: number; onlyInB: number };
  functions: RankedFunction[];
  imports: { added: string[]; removed: string[]; dangerousRemoved: string[]; dangerousAdded: string[]; fortifiedAdded: string[] };
  hardening: HardeningChange[];
  onlyInA: { name: string; addr: string; insns: number }[];
  onlyInB: { name: string; addr: string; insns: number }[];
  complete: boolean;
  notes: string[];
  ms?: number;
}

export interface RankOptions {
  /** functions to keep in the report (default 200, max 5000), highest score first */
  limit?: number;
  /** context lines around each change in the side by side rows (default 3, max 20) */
  context?: number;
  /** max side by side rows per function (default 400, max 5000) */
  maxRows?: number;
}

// ---------------------------------------------------------------- name classes

/** Canonical callee name: no import prefix, leading underscores, version or PLT suffix; lower case. */
export function canonCallee(n: string): string {
  let s = String(n ?? '').slice(0, 200);
  if (s.startsWith('__imp_')) s = s.slice(6);
  const at = s.indexOf('@');
  if (at > 0) s = s.slice(0, at);
  const dot = s.indexOf('.plt');
  if (dot > 0) s = s.slice(0, dot);
  return s.toLowerCase();
}

/** Base routine of a fortified call: __memcpy_chk -> memcpy. Plain names pass through stripped of leading underscores. */
function baseName(n: string): string {
  const c = canonCallee(n);
  if (c.startsWith('__') && c.endsWith('_chk') && c.length > 6) return c.slice(0, -4).replace(/^_+/, '');
  return c.replace(/^_+/, '');
}

const isFortified = (n: string) => { const c0 = canonCallee(n); const c = c0.startsWith('__') ? '__' + c0.replace(/^_+/, '') : c0; return c.startsWith('__') && c.endsWith('_chk') && c !== '__stack_chk' && !c.includes('stack_chk'); };

const COPY_SINKS = new Set(['memcpy', 'memmove', 'wmemcpy', 'wmemmove', 'bcopy', 'strcpy', 'strncpy', 'strcat', 'strncat', 'stpcpy', 'stpncpy', 'strlcpy', 'strlcat',
  'wcscpy', 'wcsncpy', 'wcscat', 'sprintf', 'vsprintf', 'snprintf', 'vsnprintf', 'swprintf', 'gets', 'fgets', 'read', 'pread', 'recv', 'recvfrom', 'recvmsg', 'fread',
  'scanf', 'sscanf', 'fscanf', 'vsscanf', 'lstrcpy', 'lstrcpya', 'lstrcpyw', 'lstrcat', 'lstrcata', 'lstrcatw', 'lstrcpyn', 'lstrcpyna', 'lstrcpynw', 'rtlcopymemory', 'rtlmovememory',
  'memcpy_s', 'memmove_s', 'strcpy_s', 'strncpy_s', 'strcat_s', 'sprintf_s', 'copy_from_user', 'copy_to_user', 'readfile', 'wsarecv', 'internetreadfile']);
const ALLOCATORS = new Set(['malloc', 'calloc', 'realloc', 'reallocarray', 'reallocf', 'aligned_alloc', 'posix_memalign', 'memalign', 'valloc', 'pvalloc', 'alloca',
  'xmalloc', 'xcalloc', 'xrealloc', 'g_malloc', 'g_malloc0', 'g_realloc', 'kmalloc', 'kzalloc', 'kcalloc', 'krealloc', 'vmalloc', 'vzalloc', 'kvmalloc',
  '_znwm', '_znam', '_znwj', '_znaj', 'heapalloc', 'heaprealloc', 'localalloc', 'globalalloc', 'virtualalloc', 'rtlallocateheap', 'cotaskmemalloc', 'mmap', 'sysallocstringlen', 'operator new', 'operator new[]']);
/** size argument index per allocator (default 0) */
const ALLOC_SIZE_ARGS: Record<string, number[]> = { calloc: [0, 1], xcalloc: [0, 1], kcalloc: [0, 1], realloc: [1], xrealloc: [1], g_realloc: [1], krealloc: [1], reallocarray: [1, 2], reallocf: [1],
  aligned_alloc: [1], posix_memalign: [2], memalign: [1], heapalloc: [2], heaprealloc: [3], localalloc: [1], globalalloc: [1], virtualalloc: [1], rtlallocateheap: [2], mmap: [1], sysallocstringlen: [1] };
/** length argument index per copy routine */
const COPY_LEN_ARGS: Record<string, number[]> = { memcpy: [2], memmove: [2], wmemcpy: [2], wmemmove: [2], bcopy: [2], strncpy: [2], strncat: [2], stpncpy: [2], strlcpy: [2], strlcat: [2], wcsncpy: [2],
  snprintf: [1], vsnprintf: [1], swprintf: [1], fgets: [1], read: [2], pread: [2], recv: [2], recvfrom: [2], fread: [1, 2], memcpy_s: [1, 3], memmove_s: [1, 3], strcpy_s: [1], strncpy_s: [1, 3],
  strcat_s: [1], sprintf_s: [1], copy_from_user: [2], copy_to_user: [2], rtlcopymemory: [2], rtlmovememory: [2], lstrcpyn: [2], lstrcpyna: [2], lstrcpynw: [2], readfile: [2], wsarecv: [2] };
const DANGEROUS = new Set(['strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets', 'stpcpy', 'wcscpy', 'wcscat', 'lstrcpy', 'lstrcpya', 'lstrcpyw', 'lstrcat', 'lstrcata', 'lstrcatw',
  'strcpya', 'strcpyw', 'strcata', 'strcatw', 'mktemp', 'tmpnam', 'tempnam', 'getwd', 'system', 'alloca', 'scanf', 'vscanf']);
const SAFER: Record<string, string[]> = {
  strcpy: ['strncpy', 'strlcpy', 'memcpy', 'stpncpy', 'strcpy_s', 'strncpy_s', 'strdup', 'strndup'], stpcpy: ['stpncpy', 'memcpy', 'strlcpy'],
  strcat: ['strncat', 'strlcat', 'strcat_s', 'strncat_s', 'snprintf'], sprintf: ['snprintf', 'sprintf_s', 'vsnprintf', 'asprintf'], vsprintf: ['vsnprintf', 'vsprintf_s', 'vasprintf'],
  gets: ['fgets', 'gets_s', 'getline'], wcscpy: ['wcsncpy', 'wcscpy_s', 'wmemcpy'], wcscat: ['wcsncat', 'wcscat_s'], lstrcpy: ['lstrcpyn'], lstrcpya: ['lstrcpyna'], lstrcpyw: ['lstrcpynw'],
  mktemp: ['mkstemp', 'mkostemp'], tmpnam: ['mkstemp', 'tmpfile'], tempnam: ['mkstemp'], getwd: ['getcwd'], system: ['execve', 'execv', 'posix_spawn'], alloca: ['malloc', 'calloc'], scanf: ['fgets'],
};
const ABORTS = new Set(['abort', 'exit', '_exit', '_exit_', 'quick_exit', '__assert_fail', '__assert_rtn', '_assert', '__fortify_fail', '__chk_fail', '__report_gsfailure', 'err', 'errx',
  'perror', '_invalid_parameter', '_invalid_parameter_noinfo', '_invalid_parameter_noinfo_noreturn', 'panic', 'bug', '__ubsan_handle_out_of_bounds', 'fatal', 'failfast', 'raisefailfastexception', '__fastfail']);
const CANARY = new Set(['__stack_chk_fail', '___stack_chk_fail', '__stack_chk_fail_local', '__security_check_cookie', '__report_gsfailure']);

const MAXN = 1500;
const COMPARE_MN = new Set(['cmp', 'test', 'cmn', 'tst', 'ccmp', 'ccmn', 'cmps', 'cmpb', 'cmpw', 'cmpl', 'cmpq', 'testb', 'testl', 'testq', 'ucomiss', 'ucomisd', 'comiss', 'comisd']);
const COMPARE_BRANCH = new Set(['cbz', 'cbnz', 'tbz', 'tbnz', 'jcxz', 'jecxz', 'jrcxz']);

function mnemonicOf(t: string): string { const s = String(t ?? '').trimStart(); const k = s.indexOf(' '); return (k < 0 ? s : s.slice(0, k)).toLowerCase(); }

function isCompare(i: PatchInsn): boolean {
  const m = mnemonicOf(i.text);
  if (COMPARE_MN.has(m) || COMPARE_BRANCH.has(m)) return true;
  if (m === 'subs' || m === 'adds' || m === 'ands') return /^(wzr|xzr)\b/.test(String(i.text).slice(m.length).trim());
  return false;
}
function isBranch(i: PatchInsn): boolean { return i.flow === 'cjump' || COMPARE_BRANCH.has(mnemonicOf(i.text)); }
function isCheck(i: PatchInsn): boolean { return isCompare(i) || isBranch(i); }

const RET_REG = /^(eax|rax|w0|x0|r0)\s*,/i;
/** mov of a negative constant (or all ones) into the return register: an error code. */
function isErrorReturn(i: PatchInsn): boolean {
  const m = mnemonicOf(i.text);
  const ops = String(i.text).trim().slice(m.length).trim();
  if (!RET_REG.test(ops)) return false;
  const v = ops.slice(ops.indexOf(',') + 1).trim().replace(/^#/, '');
  if (m === 'movn') return true;
  if (m === 'or' && /^0xffffffff(ffffffff)?$/i.test(v)) return true;
  if (m !== 'mov' && m !== 'movz' && m !== 'movl' && m !== 'movq') return false;
  if (/^-\d{1,10}$/.test(v) || /^-0x[0-9a-f]{1,16}$/i.test(v)) return true;
  if (/^0x[0-9a-f]{1,16}$/i.test(v)) { const x = parseInt(v.slice(2), 16); return (v.length <= 10 && x >= 0xffff0000) || /^0xffffffffffff/i.test(v); }
  return false;
}

// ---------------------------------------------------------------- line diff

/** LCS line diff (each side capped at 1500 lines), as a list of [op, index in x, index in y]. */
export function lineDiff(x: string[], y: string[]): ['=' | '-' | '+', number, number][] {
  const n = Math.min(x.length, MAXN), m = Math.min(y.length, MAXN);
  const W = m + 1;
  const dp = new Uint16Array((n + 1) * W);
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i * W + j] = x[i] === y[j] ? dp[(i + 1) * W + j + 1]! + 1 : Math.max(dp[(i + 1) * W + j]!, dp[i * W + j + 1]!);
  const out: ['=' | '-' | '+', number, number][] = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) { out.push(['=', i, j]); i++; j++; }
    else if (dp[(i + 1) * W + j]! >= dp[i * W + j + 1]!) { out.push(['-', i, j]); i++; }
    else { out.push(['+', i, j]); j++; }
  }
  while (i < n) out.push(['-', i++, j]);
  while (j < m) out.push(['+', i, j++]);
  return out;
}

/** Side by side rows from two line lists: runs of removed and added lines are paired as changes, unchanged runs beyond the context are elided. */
export function sideBySide(xa: { addr?: string; text: string }[], xb: { addr?: string; text: string }[], keyA: string[], keyB: string[], context = 3, maxRows = 400): PatchRow[] {
  const d = lineDiff(keyA, keyB);
  const rows: PatchRow[] = [];
  for (let k = 0; k < d.length;) {
    if (d[k]![0] === '=') { rows.push({ op: '=', a: xa[d[k]![1]], b: xb[d[k]![2]] }); k++; continue; }
    const del: number[] = [], add: number[] = [];
    while (k < d.length && d[k]![0] !== '=') { if (d[k]![0] === '-') del.push(d[k]![1]); else add.push(d[k]![2]); k++; }
    const pairs = Math.max(del.length, add.length);
    for (let q = 0; q < pairs; q++) {
      const a = del[q] !== undefined ? xa[del[q]!] : undefined, b = add[q] !== undefined ? xb[add[q]!] : undefined;
      rows.push({ op: a && b ? '~' : a ? '-' : '+', ...(a ? { a } : {}), ...(b ? { b } : {}) });
    }
  }
  if (xa.length > MAXN || xb.length > MAXN) rows.push({ op: '@@', skipped: Math.max(xa.length, xb.length) - MAXN, a: { text: `function longer than ${MAXN} lines, rest not compared` } });
  // elide unchanged runs far from any change
  const ctx = Math.max(0, Math.min(20, Math.floor(context)));
  const near = new Uint8Array(rows.length);
  rows.forEach((r, k) => { if (r.op !== '=') for (let q = Math.max(0, k - ctx); q <= Math.min(rows.length - 1, k + ctx); q++) near[q] = 1; });
  const out: PatchRow[] = [];
  let skip = 0;
  for (let k = 0; k < rows.length; k++) {
    if (near[k]) { if (skip) { out.push({ op: '@@', skipped: skip }); skip = 0; } out.push(rows[k]!); }
    else skip++;
  }
  if (skip) out.push({ op: '@@', skipped: skip });
  const lim = Math.max(10, Math.min(5000, Math.floor(maxRows)));
  if (out.length > lim) { const more = out.length - lim; out.length = lim; out.push({ op: '@@', skipped: more, a: { text: `${more} more rows not shown` } }); }
  return out;
}

// ---------------------------------------------------------------- signals

function ev(side: 'a' | 'b', i: PatchInsn | PatchCallSite): PatchEvidence {
  return 'text' in i ? { side, addr: i.addr, text: `${String(i.text).slice(0, 160)}${i.callee && !String(i.text).includes(i.callee) ? `  ; ${String(i.callee).slice(0, 80)}` : ''}` } : { side, addr: i.at, text: `call ${i.callee}(${i.args.join(', ')})`.slice(0, 160) };
}

function callName(i: PatchInsn): string | undefined { return i.flow === 'call' || (i.flow === 'jump' && i.callee) ? i.callee : undefined; }

function countBy(list: string[]): Map<string, number> { const m = new Map<string, number>(); for (const s of list) m.set(s, (m.get(s) ?? 0) + 1); return m; }

/** Security signals for one changed function pair. */
export function functionSignals(f: PatchFunctionInput): { signals: PatchSignal[]; stats: { added: number; removed: number; same: number } } {
  const A = f.a.insns.slice(0, MAXN), B = f.b.insns.slice(0, MAXN);
  const d = lineDiff(A.map((i) => i.norm), B.map((i) => i.norm));
  const added: PatchInsn[] = [], removed: PatchInsn[] = [];
  for (const [op, i, j] of d) { if (op === '+') added.push(B[j]!); else if (op === '-') removed.push(A[i]!); }
  const stats = { added: added.length, removed: removed.length, same: d.length - added.length - removed.length };
  const S: PatchSignal[] = [];
  const add = (s: PatchSignal) => { if (S.length < 60) S.push({ ...s, evidence: s.evidence.slice(0, 6) }); };

  // 1. new compare + branch before a copy routine (the classic bounds check fix), or one removed
  const sinkB = (i: PatchInsn) => { const c = callName(i); return c !== undefined && COPY_SINKS.has(baseName(c)); };
  const sinkA = sinkB;
  const fixed = new Set<string>();
  d.forEach(([op, , j], k) => {
    if (op === '-' || !sinkB(B[j]!)) return;
    const checks: PatchInsn[] = [];
    for (let q = k - 1; q >= 0 && q >= k - 48; q--) {
      const [o2, , j2] = d[q]!;
      if (o2 !== '-' && sinkB(B[j2]!)) break;
      if (o2 === '+' && isCheck(B[j2]!)) checks.unshift(B[j2]!);
    }
    const name = baseName(B[j]!.callee!);
    if (checks.some(isCompare) || checks.filter(isBranch).length >= 1 && checks.length >= 2 || checks.some((c) => COMPARE_BRANCH.has(mnemonicOf(c.text)))) {
      if (fixed.has(B[j]!.addr)) return;
      fixed.add(B[j]!.addr);
      add({ kind: 'bounds-check-before-copy', weight: 40, direction: 'fix', detail: `${checks.length} new compare/branch instruction${checks.length === 1 ? '' : 's'} before the call to ${name}: a new bounds or length check guards the copy`, evidence: [...checks.slice(0, 4).map((c) => ev('b', c)), ev('b', B[j]!)] });
    }
  });
  d.forEach(([op, i], k) => {
    if (op === '+' || !sinkA(A[i]!)) return;
    const gone: PatchInsn[] = [];
    let kept = 0;
    for (let q = k - 1; q >= 0 && q >= k - 48; q--) {
      const [o2, i2, j2] = d[q]!;
      if (o2 !== '+' && sinkA(A[i2]!)) break;
      if (o2 === '-' && isCompare(A[i2]!)) gone.push(A[i2]!);
      if (o2 === '+' && isCompare(B[j2]!)) kept++;
    }
    if (gone.length && !kept) add({ kind: 'removed-check-before-copy', weight: 35, direction: 'regression', detail: `a compare before the call to ${baseName(A[i]!.callee!)} is gone in the new build and none replaced it`, evidence: [...gone.slice(0, 3).map((c) => ev('a', c)), ev('a', A[i]!)] });
  });

  // 2. other new compares (any check, not only before a copy)
  const newChecks = added.filter(isCompare);
  const goneChecks = removed.filter(isCompare);
  const net = newChecks.length - goneChecks.length;
  if (net > 0) add({ kind: 'new-compare', weight: Math.min(20, 8 + 4 * (net - 1)), direction: 'fix', detail: `${net} more compare instruction${net === 1 ? '' : 's'} than before (${newChecks.length} added, ${goneChecks.length} removed): new validation`, evidence: newChecks.slice(0, 5).map((c) => ev('b', c)) });

  // 3. allocation sizes and copy lengths
  const callsByName = (cs: PatchCallSite[]) => { const m = new Map<string, PatchCallSite[]>(); for (const c of cs) { const k = baseName(c.callee); const l = m.get(k); if (l) l.push(c); else m.set(k, [c]); } return m; };
  const ca = callsByName(f.a.calls.slice(0, 2000)), cb = callsByName(f.b.calls.slice(0, 2000));
  const argDiff = (table: Record<string, number[]>, set: Set<string>, kind: 'alloc-size-changed' | 'copy-length-changed') => {
    for (const [name, lb] of cb) {
      if (!set.has(name)) continue;
      const la = ca.get(name) ?? [];
      const idx = table[name] ?? [0];
      for (let k = 0; k < Math.min(la.length, lb.length); k++) {
        const x = la[k]!, y = lb[k]!;
        const changed = idx.filter((q) => (x.args[q] ?? '?') !== (y.args[q] ?? '?'));
        if (!changed.length) continue;
        const what = changed.map((q) => `argument ${q + 1}: ${x.args[q] ?? '?'} -> ${y.args[q] ?? '?'}`).join('; ');
        add(kind === 'alloc-size-changed'
          ? { kind, weight: 30, direction: 'fix', detail: `size passed to ${name} changed (${what})`, evidence: [ev('a', x), ev('b', y)] }
          : { kind, weight: 20, direction: 'fix', detail: `length passed to ${name} changed (${what})`, evidence: [ev('a', x), ev('b', y)] });
      }
    }
  };
  argDiff(ALLOC_SIZE_ARGS, ALLOCATORS, 'alloc-size-changed');
  argDiff(COPY_LEN_ARGS, COPY_SINKS, 'copy-length-changed');
  // size computation edited right before an allocator call (arguments the value tracker could not name)
  if (!S.some((s) => s.kind === 'alloc-size-changed')) d.forEach(([op, , j], k) => {
    if (op === '-') return;
    const c = callName(B[j]!);
    if (!c || !ALLOCATORS.has(baseName(c))) return;
    const near: PatchInsn[] = [];
    for (let q = k - 1; q >= 0 && q >= k - 8; q--) {
      const [o2, i2, j2] = d[q]!;
      if (o2 === '=' && callName(B[j2]!)) break;
      if (o2 === '+' && !isBranch(B[j2]!) && !callName(B[j2]!)) near.push(B[j2]!);
      if (o2 === '-' && !isBranch(A[i2]!) && !callName(A[i2]!)) near.push(A[i2]!);
    }
    if (near.length) add({ kind: 'alloc-size-changed', weight: 25, direction: 'fix', detail: `the instructions that compute the argument of ${baseName(c)} changed`, evidence: [...near.slice(0, 4).map((x) => ev(B.includes(x) ? 'b' : 'a', x)), ev('b', B[j]!)] });
  });
  const allocA = countBy(f.a.calls.map((c) => baseName(c.callee)).filter((n) => ALLOCATORS.has(n)));
  const allocB = countBy(f.b.calls.map((c) => baseName(c.callee)).filter((n) => ALLOCATORS.has(n)));
  const newAlloc = [...allocB.keys()].filter((n) => !allocA.has(n)), goneAlloc = [...allocA.keys()].filter((n) => !allocB.has(n));
  if (newAlloc.length && goneAlloc.length) add({ kind: 'allocator-changed', weight: 15, direction: 'fix', detail: `allocator changed: ${goneAlloc.join(', ')} -> ${newAlloc.join(', ')}`, evidence: [...f.a.calls.filter((c) => goneAlloc.includes(baseName(c.callee))).slice(0, 2).map((c) => ev('a', c)), ...f.b.calls.filter((c) => newAlloc.includes(baseName(c.callee))).slice(0, 2).map((c) => ev('b', c))] });

  // 4. error paths
  const errs = added.filter(isErrorReturn).filter((i) => !removed.some((r) => r.norm === i.norm));
  if (errs.length) add({ kind: 'new-error-return', weight: 20, direction: 'fix', detail: `new error return value${errs.length === 1 ? '' : 's'} (${errs.slice(0, 3).map((e) => e.text.trim()).join('; ')})`, evidence: errs.slice(0, 4).map((e) => ev('b', e)) });
  const abortA = countBy(A.map(callName).filter((c): c is string => !!c).map(baseName).filter((n) => ABORTS.has(n)));
  const abortsAdded = added.filter((i) => { const c = callName(i); return c && ABORTS.has(baseName(c)); }).filter((i) => (abortA.get(baseName(i.callee!)) ?? 0) < B.filter((x) => x.callee === i.callee).length);
  if (abortsAdded.length) add({ kind: 'new-abort-path', weight: 15, direction: 'fix', detail: `new call${abortsAdded.length === 1 ? '' : 's'} to ${[...new Set(abortsAdded.map((i) => baseName(i.callee!)))].join(', ')}: a new failure path`, evidence: abortsAdded.slice(0, 4).map((i) => ev('b', i)) });
  if (f.b.returns > f.a.returns && !errs.length) add({ kind: 'new-return-path', weight: 10, direction: 'fix', detail: `${f.b.returns - f.a.returns} more return block${f.b.returns - f.a.returns === 1 ? '' : 's'} (${f.a.returns} -> ${f.b.returns}): a new early exit`, evidence: [] });

  // 5. dangerous routines removed or added, fortified variants
  const namesA = countBy(f.a.calls.map((c) => canonCallee(c.callee))), namesB = countBy(f.b.calls.map((c) => canonCallee(c.callee)));
  const baseA = new Set([...namesA.keys()].map(baseName)), baseB = new Set([...namesB.keys()].map(baseName));
  for (const [n, k] of namesA) {
    const b0 = n.replace(/^_+/, '');
    if (!DANGEROUS.has(b0)) continue;
    const kb = namesB.get(n) ?? 0;
    if (kb >= k) continue;
    const repl = (SAFER[b0] ?? []).filter((s) => baseB.has(s) && !baseA.has(s));
    const fort = [...namesB.keys()].filter((x) => isFortified(x) && baseName(x) === b0);
    add({ kind: 'dangerous-call-removed', weight: 35, direction: 'fix', detail: `${k - kb} call${k - kb === 1 ? '' : 's'} to ${b0} removed${repl.length ? `, ${repl.join(', ')} used instead` : fort.length ? `, ${fort.join(', ')} used instead` : ''}`, evidence: f.a.calls.filter((c) => canonCallee(c.callee) === n).slice(0, 3).map((c) => ev('a', c)) });
  }
  for (const [n, k] of namesB) {
    const b0 = n.replace(/^_+/, '');
    if (!DANGEROUS.has(b0) || (namesA.get(n) ?? 0) >= k) continue;
    add({ kind: 'dangerous-call-added', weight: 25, direction: 'regression', detail: `${k - (namesA.get(n) ?? 0)} new call${k - (namesA.get(n) ?? 0) === 1 ? '' : 's'} to ${b0}`, evidence: f.b.calls.filter((c) => canonCallee(c.callee) === n).slice(0, 3).map((c) => ev('b', c)) });
  }
  const fortNew = [...namesB.keys()].filter((n) => isFortified(n) && !namesA.has(n));
  if (fortNew.length) add({ kind: 'fortified-call', weight: 12, direction: 'fix', detail: `fortified (size checked) variant${fortNew.length === 1 ? '' : 's'} now used: ${fortNew.join(', ')}`, evidence: f.b.calls.filter((c) => fortNew.includes(canonCallee(c.callee))).slice(0, 3).map((c) => ev('b', c)) });
  const canA = [...namesA.keys()].some((n) => CANARY.has(n)), canB = [...namesB.keys()].some((n) => CANARY.has(n));
  if (canB && !canA) add({ kind: 'stack-protector-added', weight: 10, direction: 'fix', detail: 'the function now checks a stack canary before it returns', evidence: f.b.calls.filter((c) => CANARY.has(canonCallee(c.callee))).slice(0, 1).map((c) => ev('b', c)) });
  if (canA && !canB) add({ kind: 'stack-protector-removed', weight: 25, direction: 'regression', detail: 'the stack canary check of the old build is gone', evidence: f.a.calls.filter((c) => CANARY.has(canonCallee(c.callee))).slice(0, 1).map((c) => ev('a', c)) });

  // 6. any change in a function that copies or allocates is worth a look
  if (!S.length && [...baseB].some((n) => COPY_SINKS.has(n) || ALLOCATORS.has(n)) && (added.length || removed.length)) {
    const n = [...baseB].filter((x) => COPY_SINKS.has(x) || ALLOCATORS.has(x));
    add({ kind: 'sink-touched', weight: 5, direction: 'context', detail: `changed code in a function that calls ${n.slice(0, 4).join(', ')}`, evidence: [] });
  }
  return { signals: S, stats };
}

// ---------------------------------------------------------------- program level

const HARDEN_ORDER: Record<string, string[]> = { relro: ['none', 'partial', 'full'] };
const HARDEN_NEUTRAL = /^(symbols|checksum|imphash|subsystem|type|stripped|dynamicallylinked|hasentrypoint|authenticode)/i;
const HARDEN_INVERTED = /^(rpath|runpath|w\^x violation|executable stack|textrel)/i;

function hardeningChanges(a: HardeningCheck[] = [], b: HardeningCheck[] = []): HardeningChange[] {
  const out: HardeningChange[] = [];
  const mb = new Map(b.slice(0, 200).map((c) => [String(c.name), c]));
  for (const x of a.slice(0, 200)) {
    const y = mb.get(String(x.name));
    if (!y) continue;
    const before = String(x.value), after = String(y.value);
    if (before === after) continue;
    let direction: HardeningChange['direction'] = 'changed';
    const ord = HARDEN_ORDER[String(x.name).toLowerCase()];
    if (ord && ord.includes(before) && ord.includes(after)) direction = ord.indexOf(after) > ord.indexOf(before) ? 'improved' : 'regressed';
    else if (HARDEN_NEUTRAL.test(String(x.name))) direction = 'changed';
    else if (HARDEN_INVERTED.test(String(x.name))) direction = after === 'false' ? 'improved' : before === 'false' ? 'regressed' : 'changed';
    else if (before === 'false' && after !== 'false') direction = 'improved';
    else if (after === 'false' && before !== 'false') direction = 'regressed';
    out.push({ name: String(x.name).slice(0, 80), before: before.slice(0, 200), after: after.slice(0, 200), direction, ...(y.evidence ? { evidence: String(y.evidence).slice(0, 300) } : {}) });
  }
  return out;
}

function severityOf(score: number): PatchSeverity { return score >= 60 ? 'high' : score >= 30 ? 'medium' : score >= 10 ? 'low' : 'info'; }

/**
 * Rank the changed functions of a patch by security relevance and build the full report.
 * Pure: the same input gives the same report.
 */
export function rankPatch(input: PatchDiffInput, opts: RankOptions = {}): PatchDiffReport {
  const limit = Math.max(1, Math.min(5000, Math.floor(opts.limit ?? 200)));
  const ctx = opts.context ?? 3, maxRows = opts.maxRows ?? 400;
  const scored = input.functions.slice(0, 20000).map((f) => {
    const { signals, stats } = functionSignals(f);
    const score = Math.min(100, signals.reduce((n, s) => n + s.weight, 0));
    return { f, signals, stats, score };
  });
  scored.sort((x, y) => y.score - x.score || (y.stats.added + y.stats.removed) - (x.stats.added + x.stats.removed) || x.f.b.name.localeCompare(y.f.b.name));
  const functions: RankedFunction[] = scored.slice(0, limit).map(({ f, signals, stats, score }, k) => {
    const fix = signals.filter((s) => s.direction === 'fix').reduce((n, s) => n + s.weight, 0);
    const reg = signals.filter((s) => s.direction === 'regression').reduce((n, s) => n + s.weight, 0);
    const verdict: RankedFunction['verdict'] = reg > fix && reg >= 25 ? 'possible security regression' : fix >= 30 ? 'likely security fix' : score >= 10 ? 'security relevant change' : 'changed';
    const line = (i: PatchInsn) => ({ addr: i.addr, text: String(i.text).slice(0, 200) });
    const asm = sideBySide(f.a.insns.map(line), f.b.insns.map(line), f.a.insns.map((i) => i.norm), f.b.insns.map((i) => i.norm), ctx, maxRows);
    const r: RankedFunction = {
      rank: k + 1, score, severity: severityOf(score), verdict,
      a: { name: f.a.name, addr: f.a.addr, insns: f.a.insns.length, blocks: f.a.blocks, ...(f.a.fileOffset !== undefined ? { fileOffset: f.a.fileOffset } : {}) },
      b: { name: f.b.name, addr: f.b.addr, insns: f.b.insns.length, blocks: f.b.blocks, ...(f.b.fileOffset !== undefined ? { fileOffset: f.b.fileOffset } : {}) },
      match: f.match, stats, signals, asm,
    };
    if (f.a.pseudocode && f.b.pseudocode) r.pseudo = pseudoRows(f.a.pseudocode, f.b.pseudocode, ctx, maxRows);
    return r;
  });
  const ia = new Set(input.importsA.slice(0, 20000).map(canonCallee)), ib = new Set(input.importsB.slice(0, 20000).map(canonCallee));
  const addedI = [...ib].filter((x) => !ia.has(x)).sort(), removedI = [...ia].filter((x) => !ib.has(x)).sort();
  const imports = {
    added: addedI, removed: removedI,
    dangerousRemoved: removedI.filter((x) => DANGEROUS.has(x.replace(/^_+/, ''))),
    dangerousAdded: addedI.filter((x) => DANGEROUS.has(x.replace(/^_+/, ''))),
    fortifiedAdded: addedI.filter(isFortified),
  };
  const hardening = hardeningChanges(input.hardeningA, input.hardeningB);
  const count = (s: PatchSeverity) => functions.filter((f) => f.severity === s).length;
  const totals = {
    matched: input.matched, identical: input.identical, changed: input.functions.length, ranked: functions.filter((f) => f.score > 0).length,
    high: count('high'), medium: count('medium'), low: count('low'), onlyInA: input.onlyInA.length, onlyInB: input.onlyInB.length,
  };
  const top = functions.filter((f) => f.score >= 30).slice(0, 3).map((f) => `${f.b.name} (${f.score}, ${f.verdict})`);
  const parts = [`${input.functions.length} of ${input.matched} matched functions changed`];
  if (top.length) parts.push(`look first at ${top.join(', ')}`);
  if (imports.dangerousRemoved.length) parts.push(`dangerous imports removed: ${imports.dangerousRemoved.join(', ')}`);
  if (imports.dangerousAdded.length) parts.push(`dangerous imports added: ${imports.dangerousAdded.join(', ')}`);
  const imp = hardening.filter((h) => h.direction === 'improved').map((h) => h.name), reg = hardening.filter((h) => h.direction === 'regressed').map((h) => h.name);
  if (imp.length) parts.push(`hardening improved: ${imp.join(', ')}`);
  if (reg.length) parts.push(`hardening regressed: ${reg.join(', ')}`);
  const summary = input.a.sha256 && input.a.sha256 === input.b.sha256 ? 'The two files are byte for byte identical.' : parts.join('; ') + '.';
  return {
    schema: 'revlens/patchdiff@1', tool: { name: 'RevLens', version: REVLENS_VERSION }, a: input.a, b: input.b, summary, totals, functions, imports, hardening,
    onlyInA: input.onlyInA.slice(0, 200), onlyInB: input.onlyInB.slice(0, 200), complete: input.complete, notes: (input.notes ?? []).slice(0, 20), ...(input.ms !== undefined ? { ms: input.ms } : {}),
  };
}

/** Side by side rows for two pseudo code listings. */
export function pseudoRows(a: string[], b: string[], context = 3, maxRows = 400): PatchRow[] {
  const la = a.slice(0, MAXN).map((t) => ({ text: String(t).slice(0, 240) })), lb = b.slice(0, MAXN).map((t) => ({ text: String(t).slice(0, 240) }));
  const key = (t: string) => t.trim().replace(/\b(sub|loc|lab|L)_[0-9a-f]{4,}\b/g, '$1_X').replace(/0x[0-9a-f]{5,}/g, 'ADDR');
  return sideBySide(la, lb, la.map((x) => key(x.text)), lb.map((x) => key(x.text)), context, maxRows);
}

// ---------------------------------------------------------------- renderers

const SEV_SARIF: Record<PatchSeverity, string> = { high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SEV_SCORE: Record<PatchSeverity, string> = { high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };
const SIGNAL_TEXT: Record<PatchSignalKind, string> = {
  'bounds-check-before-copy': 'New bounds check before a memory copy',
  'new-compare': 'New compare (validation) instructions',
  'removed-check-before-copy': 'Check before a memory copy removed',
  'alloc-size-changed': 'Size passed to an allocator changed',
  'allocator-changed': 'Allocator routine changed',
  'copy-length-changed': 'Length passed to a copy routine changed',
  'new-error-return': 'New error return value',
  'new-abort-path': 'New abort or failure path',
  'new-return-path': 'New early return',
  'dangerous-call-removed': 'Call to a dangerous routine removed',
  'dangerous-call-added': 'Call to a dangerous routine added',
  'fortified-call': 'Fortified (size checked) routine now used',
  'stack-protector-added': 'Stack canary check added',
  'stack-protector-removed': 'Stack canary check removed',
  'sink-touched': 'Change in a function that copies or allocates',
};

/** SARIF 2.1.0: one result per security relevant changed function, plus hardening and import changes. */
export function patchDiffToSARIF(r: PatchDiffReport, minScore = 10): object {
  const ruleIds = new Set<string>();
  const results: object[] = [];
  const uri = r.b.name || 'new';
  for (const f of r.functions) {
    if (f.score < minScore || !f.signals.length) continue;
    const main = [...f.signals].sort((x, y) => y.weight - x.weight)[0]!;
    const ruleId = `patchdiff/${main.kind}`;
    ruleIds.add(main.kind);
    results.push({
      ruleId, level: SEV_SARIF[f.severity],
      message: { text: `${f.b.name}: ${f.verdict} (score ${f.score}). ${f.signals.map((s) => s.detail).join('. ')}.` },
      locations: [{
        physicalLocation: { artifactLocation: { uri }, ...(f.b.fileOffset !== undefined ? { region: { byteOffset: f.b.fileOffset, byteLength: 1 } } : {}) },
        logicalLocations: [{ name: f.b.name, fullyQualifiedName: `${f.b.name}@${f.b.addr}`, kind: 'function' }],
      }],
      partialFingerprints: { patchFunction: `${f.a.name}:${f.b.name}:${main.kind}` },
      properties: { score: f.score, severity: f.severity, verdict: f.verdict, addrA: f.a.addr, addrB: f.b.addr, signals: f.signals.map((s) => s.kind),
        evidence: f.signals.flatMap((s) => s.evidence).slice(0, 12) },
    });
  }
  for (const h of r.hardening) {
    if (h.direction === 'changed') continue;
    const kind = h.direction === 'improved' ? 'hardening-improved' : 'hardening-regressed';
    ruleIds.add(kind);
    results.push({ ruleId: `patchdiff/${kind}`, level: h.direction === 'regressed' ? 'warning' : 'note', message: { text: `${h.name}: ${h.before} -> ${h.after}${h.evidence ? ` (${h.evidence})` : ''}` },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }], properties: { check: h.name, before: h.before, after: h.after } });
  }
  for (const [kind, list] of [['dangerous-import-removed', r.imports.dangerousRemoved], ['dangerous-import-added', r.imports.dangerousAdded]] as const) {
    if (!list.length) continue;
    ruleIds.add(kind);
    results.push({ ruleId: `patchdiff/${kind}`, level: kind === 'dangerous-import-added' ? 'warning' : 'note', message: { text: `${kind === 'dangerous-import-added' ? 'New imports' : 'No longer imported'}: ${list.join(', ')}` },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }], properties: { symbols: list } });
  }
  const extra: Record<string, string> = { 'hardening-improved': 'Binary hardening improved', 'hardening-regressed': 'Binary hardening regressed', 'dangerous-import-removed': 'Dangerous import removed', 'dangerous-import-added': 'Dangerous import added' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'RevLens patchdiff', version: r.tool.version, informationUri: 'https://github.com/aniruddhaadak80/re',
        rules: [...ruleIds].sort().map((k) => ({ id: `patchdiff/${k}`, name: k, shortDescription: { text: SIGNAL_TEXT[k as PatchSignalKind] ?? extra[k] ?? k },
          properties: { tags: ['security', 'patch-diff'], 'security-severity': k.includes('regress') || k.endsWith('-added') && k.startsWith('dangerous') || k.endsWith('-removed') && k.startsWith('stack') ? '6.5' : SEV_SCORE.medium } })) } },
      results,
      artifacts: [{ location: { uri: r.a.name || 'old' }, length: r.a.size, hashes: { sha256: r.a.sha256 } }, { location: { uri }, length: r.b.size, hashes: { sha256: r.b.sha256 } }],
      properties: { summary: r.summary, totals: r.totals },
    }],
  };
}

function mdCell(s: unknown): string { return String(s ?? '').replace(/[|\\`*_<>[\]]/g, (c) => '\\' + c).replace(/\r?\n/g, ' '); }
function fence(s: string): string { return s.replace(/```/g, '`\u200b``'); }

function rowsToText(rows: PatchRow[], width = 52): string[] {
  const pad = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s.padEnd(n));
  return rows.map((r) => {
    if (r.op === '@@') return `@@ ${r.a?.text ?? `${r.skipped ?? 0} unchanged lines`} @@`;
    const a = r.a ? `${r.a.addr ? r.a.addr.padStart(10) + '  ' : ''}${r.a.text}` : '';
    const b = r.b ? `${r.b.addr ? r.b.addr.padStart(10) + '  ' : ''}${r.b.text}` : '';
    const mark = r.op === '=' ? ' ' : r.op === '~' ? '|' : r.op === '-' ? '<' : '>';
    return `${pad(a, width)} ${mark} ${b}`;
  });
}

/** Markdown report: summary, ranked table, hardening and import changes, then each top function with its signals and side by side diffs. */
export function patchDiffToMarkdown(r: PatchDiffReport, opts: { details?: number } = {}): string {
  const L: string[] = [];
  const details = Math.max(0, Math.min(50, opts.details ?? 10));
  L.push(`# RevLens patch diff: ${mdCell(r.a.name)} -> ${mdCell(r.b.name)}`, '', mdCell(r.summary), '');
  L.push('| | Old | New |', '| --- | --- | --- |', `| File | ${mdCell(r.a.name)} | ${mdCell(r.b.name)} |`, `| Format | ${mdCell(r.a.format)} ${mdCell(r.a.arch)} | ${mdCell(r.b.format)} ${mdCell(r.b.arch)} |`,
    `| Size | ${r.a.size} | ${r.b.size} |`, `| SHA-256 | \`${mdCell(r.a.sha256)}\` | \`${mdCell(r.b.sha256)}\` |`, '');
  const t = r.totals;
  L.push(`Functions: ${t.matched} matched, ${t.identical} identical, ${t.changed} changed (${t.high} high, ${t.medium} medium, ${t.low} low), ${t.onlyInA} only in old, ${t.onlyInB} only in new.${r.complete ? '' : ' Analysis hit its time budget, results are partial.'}`, '');
  const ranked = r.functions.filter((f) => f.score > 0);
  if (ranked.length) {
    L.push('## Ranked changes', '', '| # | Function (new) | Old address | New address | Score | Severity | Verdict | Signals |', '| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const f of ranked.slice(0, 100)) L.push(`| ${f.rank} | ${mdCell(f.b.name)} | ${f.a.addr} | ${f.b.addr} | ${f.score} | ${f.severity} | ${f.verdict} | ${f.signals.map((s) => s.kind).join(', ')} |`);
    L.push('');
  }
  const rest = r.functions.filter((f) => f.score === 0);
  if (rest.length) L.push(`Other changed functions without security signals: ${rest.slice(0, 60).map((f) => mdCell(f.b.name)).join(', ')}${rest.length > 60 ? ` and ${rest.length - 60} more` : ''}.`, '');
  if (r.hardening.length) { L.push('## Hardening', '', '| Check | Old | New | Change |', '| --- | --- | --- | --- |'); for (const h of r.hardening) L.push(`| ${mdCell(h.name)} | ${mdCell(h.before)} | ${mdCell(h.after)} | ${h.direction} |`); L.push(''); }
  const im = r.imports;
  if (im.added.length || im.removed.length) {
    L.push('## Imports', '');
    if (im.dangerousRemoved.length) L.push(`- Dangerous imports removed: ${im.dangerousRemoved.map(mdCell).join(', ')}`);
    if (im.dangerousAdded.length) L.push(`- Dangerous imports added: ${im.dangerousAdded.map(mdCell).join(', ')}`);
    if (im.fortifiedAdded.length) L.push(`- Fortified imports added: ${im.fortifiedAdded.map(mdCell).join(', ')}`);
    L.push(`- Added: ${im.added.slice(0, 80).map(mdCell).join(', ') || 'none'}`, `- Removed: ${im.removed.slice(0, 80).map(mdCell).join(', ') || 'none'}`, '');
  }
  if (r.onlyInB.length) L.push(`New functions: ${r.onlyInB.slice(0, 40).map((f) => `${mdCell(f.name)} (${f.addr})`).join(', ')}.`, '');
  if (r.onlyInA.length) L.push(`Removed functions: ${r.onlyInA.slice(0, 40).map((f) => `${mdCell(f.name)} (${f.addr})`).join(', ')}.`, '');
  for (const f of ranked.slice(0, details)) {
    L.push(`## ${f.rank}. ${mdCell(f.b.name)}: ${f.verdict} (score ${f.score})`, '');
    L.push(`Old ${mdCell(f.a.name)} at ${f.a.addr} (${f.a.insns} instructions, ${f.a.blocks} blocks), new at ${f.b.addr} (${f.b.insns} instructions, ${f.b.blocks} blocks). Matched by ${f.match.method}, confidence ${f.match.confidence}. ${f.stats.added} lines added, ${f.stats.removed} removed.`, '');
    for (const s of f.signals) {
      L.push(`- **${mdCell(s.kind)}** (+${s.weight}, ${s.direction}): ${mdCell(s.detail)}`);
      for (const e of s.evidence) L.push(`  - ${e.side === 'a' ? 'old' : 'new'} ${e.addr}: \`${e.text.replace(/`/g, "'")}\``);
    }
    L.push('', 'Disassembly, old on the left, new on the right:', '', '```text', ...rowsToText(f.asm).map(fence), '```', '');
    if (f.pseudo) L.push('Pseudo code:', '', '```text', ...rowsToText(f.pseudo, 60).map(fence), '```', '');
  }
  L.push(`Generated by RevLens ${r.tool.version}. Scores are heuristics that point at what to review first, not proof of a vulnerability.`);
  return L.join('\n');
}

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"'`]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c] as string));
const SEV_COLOR: Record<PatchSeverity, string> = { high: '#f97316', medium: '#f5b301', low: '#14b8a6', info: '#94a3b8' };
const sevColor = (s: unknown) => (Object.prototype.hasOwnProperty.call(SEV_COLOR, String(s)) ? SEV_COLOR[s as PatchSeverity] : '#94a3b8');
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

function rowsToHtml(rows: PatchRow[]): string {
  const cell = (x: { addr?: string; text: string } | undefined, cls: string) => (x ? `<td class="ad">${esc(x.addr ?? '')}</td><td class="${cls}">${esc(x.text)}</td>` : '<td class="ad"></td><td></td>');
  return rows.map((r) => {
    if (r.op === '@@') return `<tr class="gap"><td colspan="4">${esc(r.a?.text ?? `${num(r.skipped)} unchanged lines`)}</td></tr>`;
    const ca = r.op === '=' ? '' : r.op === '+' ? '' : 'del', cb = r.op === '=' ? '' : r.op === '-' ? '' : 'ins';
    return `<tr>${cell(r.a, ca)}${cell(r.b, cb)}</tr>`;
  }).join('');
}

/** Self contained HTML report (no scripts, strict CSP, every value escaped) with side by side diffs. */
export function patchDiffToHTML(r: PatchDiffReport, opts: { details?: number } = {}): string {
  const details = Math.max(0, Math.min(50, opts.details ?? 10));
  const ranked = r.functions.filter((f) => f.score > 0);
  const table = ranked.slice(0, 100).map((f) => `<tr><td>${num(f.rank)}</td><td><a href="#f${num(f.rank)}">${esc(f.b.name)}</a></td><td><code>${esc(f.a.addr)}</code></td><td><code>${esc(f.b.addr)}</code></td><td>${num(f.score)}</td><td><b style="color:${sevColor(f.severity)}">${esc(f.severity)}</b></td><td>${esc(f.verdict)}</td></tr>`).join('');
  const hard = r.hardening.map((h) => `<tr><td>${esc(h.name)}</td><td>${esc(h.before)}</td><td>${esc(h.after)}</td><td>${esc(h.direction)}</td></tr>`).join('');
  const blocks = ranked.slice(0, details).map((f) => `<section id="f${num(f.rank)}"><h2>${num(f.rank)}. ${esc(f.b.name)} <small style="color:${sevColor(f.severity)}">${esc(f.verdict)}, score ${num(f.score)}</small></h2>
<p class="k">old ${esc(f.a.name)} at <code>${esc(f.a.addr)}</code> (${num(f.a.insns)} instructions), new at <code>${esc(f.b.addr)}</code> (${num(f.b.insns)} instructions); matched by ${esc(f.match.method)}, confidence ${num(f.match.confidence)}</p>
<ul>${f.signals.map((s) => `<li><b>${esc(s.kind)}</b> (+${num(s.weight)}, ${esc(s.direction)}): ${esc(s.detail)}${s.evidence.length ? `<ul>${s.evidence.map((e) => `<li>${e.side === 'a' ? 'old' : 'new'} <code>${esc(e.addr)}</code> ${esc(e.text)}</li>`).join('')}</ul>` : ''}</li>`).join('')}</ul>
<div class="sx"><table class="d"><tr><th colspan="2">old</th><th colspan="2">new</th></tr>${rowsToHtml(f.asm)}</table></div>
${f.pseudo ? `<h3>Pseudo code</h3><div class="sx"><table class="d"><tr><th colspan="2">old</th><th colspan="2">new</th></tr>${rowsToHtml(f.pseudo)}</table></div>` : ''}</section>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RevLens patch diff: ${esc(r.a.name)} to ${esc(r.b.name)}</title>
<style>:root{color-scheme:dark light}body{margin:0;font:15px/1.55 system-ui,sans-serif;background:#0a0a0b;color:#e7e5e4}main{max-width:1200px;margin:auto;padding:32px 20px}h1{color:#ffd166;margin:0 0 4px}h2{color:#f5b301;margin-top:32px}code{color:#ffd166;word-break:break-all}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #27272a;text-align:left;vertical-align:top}th{color:#a8a29e;font-weight:600}.k{color:#a8a29e}.sx{overflow-x:auto}.d td{font:12.5px/1.45 ui-monospace,monospace;white-space:pre;border:0;padding:1px 8px}.d .ad{color:#78716c}.d .del{background:#ef444426}.d .ins{background:#22c55e26}.d .gap td{color:#78716c;text-align:center;background:#18181b}a{color:#5eead4}
@media (prefers-color-scheme:light){body{background:#fafaf9;color:#1c1917}h1{color:#92400e}h2{color:#b45309}code{color:#92400e}.k,.d .ad,th{color:#57534e}td,th{border-color:#e7e5e4}.d .gap td{background:#f5f5f4}a{color:#0f766e}}</style></head>
<body><main><h1>Patch diff</h1><p class="k">${esc(r.a.name)} (<code>${esc(r.a.sha256)}</code>) to ${esc(r.b.name)} (<code>${esc(r.b.sha256)}</code>), ${esc(r.b.format)} ${esc(r.b.arch)}</p><p>${esc(r.summary)}</p>
<h2>Ranked changes (${ranked.length})</h2><div class="sx"><table><tr><th>#</th><th>Function</th><th>Old</th><th>New</th><th>Score</th><th>Severity</th><th>Verdict</th></tr>${table}</table></div>
${hard ? `<h2>Hardening</h2><table><tr><th>Check</th><th>Old</th><th>New</th><th>Change</th></tr>${hard}</table>` : ''}
${r.imports.added.length || r.imports.removed.length ? `<h2>Imports</h2><p>Added: ${esc(r.imports.added.join(', ') || 'none')}</p><p>Removed: ${esc(r.imports.removed.join(', ') || 'none')}</p>` : ''}
${blocks}<p class="k">Generated by RevLens ${esc(r.tool.version)}. Scores are heuristics that point at what to review first, not proof of a vulnerability.</p></main></body></html>`;
}
