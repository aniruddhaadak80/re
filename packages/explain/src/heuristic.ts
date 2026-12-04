// Evidence-only explainer: a short explanation built straight from the facts, with no model at
// all. It is the fallback when no local model is available (no WebGPU, no Ollama), and a
// baseline to compare a model against. Every sentence cites the facts it was built from.

import { isAutoName, type EvidencePack, type Fact } from './pack.js';
import type { Answer, Statement, RenameSuggestion } from './answer.js';

/** API name groups. Matched on the import or callee name with leading underscores and suffixes removed. */
const CATEGORIES: { id: string; verb: string; label: string; re: RegExp }[] = [
  { id: 'net', verb: 'net', label: 'network I/O', re: /^(socket|connect|bind|listen|accept4?|send(to|msg)?|recv(from|msg)?|getaddrinfo|gethostbyname|inet_\w+|htons|ntohs|WSAStartup|WSASocket\w*|Internet\w+|HttpSendRequest\w*|WinHttp\w+|URLDownloadToFile\w*|curl_\w+|SSL_\w+)$/i },
  { id: 'proc', verb: 'spawn', label: 'process creation or execution', re: /^(fork|vfork|exec[lv]p?e?|execve|system|popen|posix_spawnp?|CreateProcess\w*|ShellExecute\w*|WinExec|CreateRemoteThread\w*|NtCreateThreadEx)$/i },
  { id: 'inject', verb: 'inject', label: 'memory of other processes', re: /^(VirtualAllocEx|WriteProcessMemory|ReadProcessMemory|OpenProcess|ptrace|NtWriteVirtualMemory|process_vm_\w+)$/i },
  { id: 'crypto', verb: 'crypt', label: 'cryptography', re: /^(Crypt\w+|BCrypt\w+|EVP_\w+|AES_\w+|SHA\d*_\w+|MD5_\w+|RAND_bytes|arc4random\w*|getrandom|mbedtls_\w+)$/i },
  { id: 'reg', verb: 'reg', label: 'the Windows registry', re: /^(Reg\w+(Key|Value)\w*|SHGetValue\w*)$/i },
  { id: 'file', verb: 'file', label: 'file I/O', re: /^(f?open(at)?64?|fdopen|f?read|f?write|fclose|close|fgets|fputs|fprintf|fscanf|fseek|ftell|lseek|unlink|remove|rename|mkdir|rmdir|stat|lstat|fstat|access|opendir|readdir|CreateFile\w*|ReadFile|WriteFile|DeleteFile\w*|CopyFile\w*|MoveFile\w*|FindFirstFile\w*|FindNextFile\w*)$/i },
  { id: 'mem', verb: 'alloc', label: 'heap memory', re: /^(malloc|calloc|realloc|free|operator new|operator delete|_Znwm|_Znam|_ZdlPv|_ZdaPv|HeapAlloc|HeapFree|VirtualAlloc|VirtualFree|mmap|munmap|mprotect|VirtualProtect)$/i },
  { id: 'cmp', verb: 'check', label: 'string or memory comparison', re: /^(str(n)?cmp|str(n)?casecmp|memcmp|wcscmp|lstrcmp\w*|CompareString\w*|bcmp|strstr|strcasestr)$/i },
  { id: 'str', verb: 'format', label: 'string building', re: /^(s?n?printf|v?s?n?printf|strcpy|strncpy|strcat|strncat|strlen|strdup|memcpy|memmove|memset|wcslen|lstrlen\w*|wsprintf\w*|__\w+_chk)$/i },
  { id: 'out', verb: 'print', label: 'console output', re: /^(puts|printf|putchar|fputs|fwrite|write|WriteConsole\w*|perror|NSLog|__android_log_print)$/i },
  { id: 'in', verb: 'read_input', label: 'console or argument input', re: /^(gets|fgets|scanf|getchar|getline|getenv|getopt\w*|GetCommandLine\w*|ReadConsole\w*)$/i },
  { id: 'time', verb: 'time', label: 'time and sleeping', re: /^(sleep|usleep|nanosleep|Sleep\w*|time|gettimeofday|clock_gettime|GetTickCount\w*|QueryPerformanceCounter)$/i },
  { id: 'dyn', verb: 'resolve', label: 'run-time symbol loading', re: /^(dlopen|dlsym|LoadLibrary\w*|GetProcAddress|GetModuleHandle\w*|LdrGetProcedureAddress)$/i },
  { id: 'exit', verb: 'exit', label: 'process exit or abort', re: /^(exit|_exit|abort|__stack_chk_fail|ExitProcess|TerminateProcess|__assert_fail)$/i },
];

function baseName(n: string): string { return n.replace(/@.*$/, '').replace(/^_+(?=[A-Za-z])/, '').replace(/^(imp_|__imp_)/, ''); }
export function categoryOf(name: string): (typeof CATEGORIES)[number] | undefined {
  const b = baseName(name);
  return CATEGORIES.find((c) => c.re.test(b));
}

const cite = (fs: Fact[]) => fs.map((f) => f.id);
const list = (xs: string[], max = 4) => xs.slice(0, max).join(', ') + (xs.length > max ? ` and ${xs.length - max} more` : '');

/** An explanation of a pack made only from its facts. */
export function heuristicExplain(pack: EvidencePack): Answer {
  const statements: Statement[] = [];
  const renames: RenameSuggestion[] = [];
  const unknowns: string[] = [];
  const fnFact = pack.facts.find((f) => f.kind === 'function');
  const calls = pack.facts.filter((f) => f.kind === 'call');
  const imports = pack.facts.filter((f) => f.kind === 'import');
  const strings = pack.facts.filter((f) => f.kind === 'string');
  const consts = pack.facts.filter((f) => f.kind === 'insn' && f.value);
  const findings = pack.facts.filter((f) => f.kind === 'finding');

  if (pack.scope === 'function' && pack.function && fnFact) {
    statements.push({ text: fnFact.text.replace(/^function /, 'The function ') + '.', cites: [fnFact.id] });
    const groups = new Map<string, { cat: (typeof CATEGORIES)[number]; facts: Fact[]; names: Set<string> }>();
    for (const c of [...calls, ...imports]) {
      if (!c.value) continue;
      const cat = categoryOf(c.value);
      if (!cat) continue;
      const g = groups.get(cat.id) ?? { cat, facts: [], names: new Set<string>() };
      g.facts.push(c); g.names.add(baseName(c.value));
      groups.set(cat.id, g);
    }
    const order = [...groups.values()].sort((a, b) => CATEGORIES.indexOf(a.cat) - CATEGORIES.indexOf(b.cat));
    for (const g of order) statements.push({ text: `Uses ${g.cat.label}: calls ${list([...g.names])}.`, cites: cite(g.facts.slice(0, 8)) });
    const local = calls.filter((c) => c.value && !categoryOf(c.value) && !imports.some((i) => i.value === c.value));
    if (local.length) statements.push({ text: `Calls ${local.length} other function${local.length > 1 ? 's' : ''} in this binary: ${list([...new Set(local.map((c) => c.value!))])}.`, cites: cite(local.slice(0, 8)) });
    if (strings.length) statements.push({ text: `References ${strings.length} string${strings.length > 1 ? 's' : ''}, including ${list(strings.map((s) => JSON.stringify(s.value!.slice(0, 60))), 3)}.`, cites: cite(strings.slice(0, 6)) });
    if (consts.length) statements.push({ text: `Loads the constant${consts.length > 1 ? 's' : ''} ${list(consts.map((c) => c.value!), 5)}.`, cites: cite(consts.slice(0, 6)) });
    if (!calls.length && !strings.length) unknowns.push('The function makes no calls and references no strings, so its purpose cannot be read from evidence alone; read the pseudo code.');
    if (pack.function.autoNamed) {
      const verbs = order.map((g) => g.cat.verb).filter((v) => v !== 'exit' && v !== 'alloc').slice(0, 2);
      const strHint = strings.map((s) => s.value!.toLowerCase().match(/[a-z]{4,12}/)?.[0]).find((w) => w && !['https', 'http', 'error', 'usage', 'the', 'this'].includes(w));
      const words = verbs.length ? verbs : strHint ? ['uses', strHint] : [];
      if (words.length) {
        const name = `${words.join('_')}_${pack.function.addr.slice(2)}`.replace(/[^A-Za-z0-9_]/g, '_').slice(0, 64);
        const backing = verbs.length ? order.filter((g) => verbs.includes(g.cat.verb)).flatMap((g) => g.facts).slice(0, 6) : strings.slice(0, 2);
        renames.push({ address: pack.function.addr, name, reason: verbs.length ? `it calls ${list(order.filter((g) => verbs.includes(g.cat.verb)).flatMap((g) => [...g.names]), 4)}` : `it references the string ${JSON.stringify(strings[0]!.value!.slice(0, 60))}`, cites: cite(backing) });
      }
    }
    const fn = pack.function;
    const summary = order.length ? `${fn.name} mainly does ${list(order.map((g) => g.cat.label), 3)}.` : `${fn.name} is a ${fnFact.text.match(/(\d+) instructions/)?.[1] ?? 'small'}-instruction routine with no recognised library calls.`;
    return { summary, statements, renames, unknowns, model: 'evidence-only' };
  }

  // whole binary
  const fileFact = pack.facts.find((f) => f.kind === 'file');
  if (fileFact) statements.push({ text: fileFact.text.replace(/^file is/, 'The file is') + '.', cites: [fileFact.id] });
  const groups = new Map<string, { cat: (typeof CATEGORIES)[number]; facts: Fact[]; names: Set<string> }>();
  for (const i of imports) {
    const cat = i.value ? categoryOf(i.value) : undefined;
    if (!cat) continue;
    const g = groups.get(cat.id) ?? { cat, facts: [], names: new Set<string>() };
    g.facts.push(i); g.names.add(baseName(i.value!));
    groups.set(cat.id, g);
  }
  for (const g of [...groups.values()].sort((a, b) => CATEGORIES.indexOf(a.cat) - CATEGORIES.indexOf(b.cat))) statements.push({ text: `Imports APIs for ${g.cat.label}: ${list([...g.names])}.`, cites: cite(g.facts.slice(0, 8)) });
  for (const f of findings.slice(0, 5)) statements.push({ text: f.text.replace(/^finding /, 'RevLens finding ') + (f.text.endsWith('.') ? '' : '.'), cites: [f.id] });
  const tagged = strings.filter((s) => /\((url|ip|path|registry|command|email|crypto|secret-like)\)$/.test(s.text));
  if (tagged.length) statements.push({ text: `Contains notable strings such as ${list(tagged.map((s) => JSON.stringify(s.value!.slice(0, 60))), 3)}.`, cites: cite(tagged.slice(0, 6)) });
  if (!imports.length) unknowns.push('No imports were parsed, so behaviour cannot be inferred from the import table (packed, static or not native code).');
  const summary = `${pack.file.name ?? 'The file'} is ${pack.file.format ?? 'a file'}${groups.size ? ` that imports ${list([...groups.values()].map((g) => g.cat.label), 3)}` : ''}.`;
  return { summary, statements, renames, unknowns, model: 'evidence-only' };
}
