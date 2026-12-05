// Prototypes of well known library functions (C runtime, POSIX, Win32). They give call arity,
// return width and the seed types for type propagation (char *, void *, size_t, FILE *).
// Written from the public C standard / POSIX / Win32 documentation.

export interface Proto { ret: string; params: string[]; variadic?: boolean; noreturn?: boolean }

const P = (ret: string, params: string[], variadic = false): Proto => ({ ret, params, ...(variadic ? { variadic } : {}) });

const DB: Record<string, Proto> = {
  // stdio
  printf: P('int', ['const char *'], true), fprintf: P('int', ['FILE *', 'const char *'], true), sprintf: P('int', ['char *', 'const char *'], true),
  snprintf: P('int', ['char *', 'size_t', 'const char *'], true), dprintf: P('int', ['int', 'const char *'], true),
  vprintf: P('int', ['const char *', 'void *']), vfprintf: P('int', ['FILE *', 'const char *', 'void *']), vsnprintf: P('int', ['char *', 'size_t', 'const char *', 'void *']),
  __printf_chk: P('int', ['int', 'const char *'], true), __fprintf_chk: P('int', ['FILE *', 'int', 'const char *'], true), __sprintf_chk: P('int', ['char *', 'int', 'size_t', 'const char *'], true),
  __snprintf_chk: P('int', ['char *', 'size_t', 'int', 'size_t', 'const char *'], true),
  scanf: P('int', ['const char *'], true), sscanf: P('int', ['const char *', 'const char *'], true), fscanf: P('int', ['FILE *', 'const char *'], true), __isoc99_sscanf: P('int', ['const char *', 'const char *'], true), __isoc99_scanf: P('int', ['const char *'], true),
  puts: P('int', ['const char *']), fputs: P('int', ['const char *', 'FILE *']), putchar: P('int', ['int']), fputc: P('int', ['int', 'FILE *']), putc: P('int', ['int', 'FILE *']),
  getchar: P('int', []), fgetc: P('int', ['FILE *']), getc: P('int', ['FILE *']), fgets: P('char *', ['char *', 'int', 'FILE *']), ungetc: P('int', ['int', 'FILE *']),
  fopen: P('FILE *', ['const char *', 'const char *']), fdopen: P('FILE *', ['int', 'const char *']), freopen: P('FILE *', ['const char *', 'const char *', 'FILE *']), fclose: P('int', ['FILE *']), fflush: P('int', ['FILE *']),
  fread: P('size_t', ['void *', 'size_t', 'size_t', 'FILE *']), fwrite: P('size_t', ['const void *', 'size_t', 'size_t', 'FILE *']), fseek: P('int', ['FILE *', 'long', 'int']), ftell: P('long', ['FILE *']),
  feof: P('int', ['FILE *']), ferror: P('int', ['FILE *']), clearerr: P('void', ['FILE *']), setvbuf: P('int', ['FILE *', 'char *', 'int', 'size_t']), perror: P('void', ['const char *']),
  remove: P('int', ['const char *']), rename: P('int', ['const char *', 'const char *']), tmpfile: P('FILE *', []), popen: P('FILE *', ['const char *', 'const char *']), pclose: P('int', ['FILE *']),
  // string
  strlen: P('size_t', ['const char *']), strnlen: P('size_t', ['const char *', 'size_t']), strcmp: P('int', ['const char *', 'const char *']), strncmp: P('int', ['const char *', 'const char *', 'size_t']),
  strcasecmp: P('int', ['const char *', 'const char *']), strncasecmp: P('int', ['const char *', 'const char *', 'size_t']), strcpy: P('char *', ['char *', 'const char *']), strncpy: P('char *', ['char *', 'const char *', 'size_t']),
  strcat: P('char *', ['char *', 'const char *']), strncat: P('char *', ['char *', 'const char *', 'size_t']), strchr: P('char *', ['const char *', 'int']), strrchr: P('char *', ['const char *', 'int']),
  strstr: P('char *', ['const char *', 'const char *']), strdup: P('char *', ['const char *']), strndup: P('char *', ['const char *', 'size_t']), strtok: P('char *', ['char *', 'const char *']),
  strspn: P('size_t', ['const char *', 'const char *']), strcspn: P('size_t', ['const char *', 'const char *']), strpbrk: P('char *', ['const char *', 'const char *']), strerror: P('char *', ['int']),
  strcoll: P('int', ['const char *', 'const char *']), strxfrm: P('size_t', ['char *', 'const char *', 'size_t']),
  memcpy: P('void *', ['void *', 'const void *', 'size_t']), memmove: P('void *', ['void *', 'const void *', 'size_t']), memset: P('void *', ['void *', 'int', 'size_t']), memcmp: P('int', ['const void *', 'const void *', 'size_t']),
  memchr: P('void *', ['const void *', 'int', 'size_t']), __memcpy_chk: P('void *', ['void *', 'const void *', 'size_t', 'size_t']), __memset_chk: P('void *', ['void *', 'int', 'size_t', 'size_t']),
  __strcpy_chk: P('char *', ['char *', 'const char *', 'size_t']),
  // stdlib
  malloc: P('void *', ['size_t']), calloc: P('void *', ['size_t', 'size_t']), realloc: P('void *', ['void *', 'size_t']), free: P('void', ['void *']), reallocarray: P('void *', ['void *', 'size_t', 'size_t']),
  atoi: P('int', ['const char *']), atol: P('long', ['const char *']), atof: P('double', ['const char *']), strtol: P('long', ['const char *', 'char **', 'int']), strtoul: P('unsigned long', ['const char *', 'char **', 'int']),
  strtoll: P('long long', ['const char *', 'char **', 'int']), strtoull: P('unsigned long long', ['const char *', 'char **', 'int']), strtod: P('double', ['const char *', 'char **']),
  getenv: P('char *', ['const char *']), setenv: P('int', ['const char *', 'const char *', 'int']), unsetenv: P('int', ['const char *']), system: P('int', ['const char *']),
  exit: { ret: 'void', params: ['int'], noreturn: true }, _exit: { ret: 'void', params: ['int'], noreturn: true }, abort: { ret: 'void', params: [], noreturn: true },
  atexit: P('int', ['void *']), qsort: P('void', ['void *', 'size_t', 'size_t', 'void *']), bsearch: P('void *', ['const void *', 'const void *', 'size_t', 'size_t', 'void *']),
  rand: P('int', []), srand: P('void', ['unsigned int']), abs: P('int', ['int']), labs: P('long', ['long']),
  __stack_chk_fail: { ret: 'void', params: [], noreturn: true }, __assert_fail: { ret: 'void', params: ['const char *', 'const char *', 'unsigned int', 'const char *'], noreturn: true },
  __cxa_atexit: P('int', ['void *', 'void *', 'void *']), __libc_start_main: P('int', ['void *', 'int', 'char **', 'void *', 'void *', 'void *', 'void *']),
  // ctype
  isalpha: P('int', ['int']), isdigit: P('int', ['int']), isspace: P('int', ['int']), isalnum: P('int', ['int']), isupper: P('int', ['int']), islower: P('int', ['int']), isxdigit: P('int', ['int']),
  toupper: P('int', ['int']), tolower: P('int', ['int']), __ctype_b_loc: P('unsigned short **', []), __errno_location: P('int *', []),
  // posix
  open: P('int', ['const char *', 'int'], true), openat: P('int', ['int', 'const char *', 'int'], true), close: P('int', ['int']), read: P('ssize_t', ['int', 'void *', 'size_t']), write: P('ssize_t', ['int', 'const void *', 'size_t']),
  lseek: P('off_t', ['int', 'off_t', 'int']), unlink: P('int', ['const char *']), access: P('int', ['const char *', 'int']), stat: P('int', ['const char *', 'void *']), fstat: P('int', ['int', 'void *']),
  mmap: P('void *', ['void *', 'size_t', 'int', 'int', 'int', 'off_t']), munmap: P('int', ['void *', 'size_t']), mprotect: P('int', ['void *', 'size_t', 'int']),
  fork: P('pid_t', []), execve: P('int', ['const char *', 'char **', 'char **']), execvp: P('int', ['const char *', 'char **']), execl: P('int', ['const char *', 'const char *'], true), waitpid: P('pid_t', ['pid_t', 'int *', 'int']),
  getpid: P('pid_t', []), kill: P('int', ['pid_t', 'int']), sleep: P('unsigned int', ['unsigned int']), usleep: P('int', ['unsigned int']), time: P('time_t', ['time_t *']), signal: P('void *', ['int', 'void *']),
  socket: P('int', ['int', 'int', 'int']), connect: P('int', ['int', 'const void *', 'socklen_t']), bind: P('int', ['int', 'const void *', 'socklen_t']), listen: P('int', ['int', 'int']), accept: P('int', ['int', 'void *', 'socklen_t *']),
  send: P('ssize_t', ['int', 'const void *', 'size_t', 'int']), recv: P('ssize_t', ['int', 'void *', 'size_t', 'int']), dlopen: P('void *', ['const char *', 'int']), dlsym: P('void *', ['void *', 'const char *']), dlclose: P('int', ['void *']),
  pthread_create: P('int', ['void *', 'const void *', 'void *', 'void *']), pthread_join: P('int', ['unsigned long', 'void **']), pthread_mutex_lock: P('int', ['void *']), pthread_mutex_unlock: P('int', ['void *']),
  ptrace: P('long', ['int', 'pid_t', 'void *', 'void *']), setlocale: P('char *', ['int', 'const char *']), localeconv: P('void *', []),
  // win32 (ANSI / wide)
  MessageBoxA: P('int', ['HWND', 'LPCSTR', 'LPCSTR', 'UINT']), MessageBoxW: P('int', ['HWND', 'LPCWSTR', 'LPCWSTR', 'UINT']), GetProcAddress: P('FARPROC', ['HMODULE', 'LPCSTR']),
  LoadLibraryA: P('HMODULE', ['LPCSTR']), LoadLibraryW: P('HMODULE', ['LPCWSTR']), GetModuleHandleA: P('HMODULE', ['LPCSTR']), GetModuleHandleW: P('HMODULE', ['LPCWSTR']),
  CreateFileA: P('HANDLE', ['LPCSTR', 'DWORD', 'DWORD', 'void *', 'DWORD', 'DWORD', 'HANDLE']), CreateFileW: P('HANDLE', ['LPCWSTR', 'DWORD', 'DWORD', 'void *', 'DWORD', 'DWORD', 'HANDLE']),
  ReadFile: P('BOOL', ['HANDLE', 'void *', 'DWORD', 'DWORD *', 'void *']), WriteFile: P('BOOL', ['HANDLE', 'const void *', 'DWORD', 'DWORD *', 'void *']), CloseHandle: P('BOOL', ['HANDLE']),
  VirtualAlloc: P('void *', ['void *', 'size_t', 'DWORD', 'DWORD']), VirtualProtect: P('BOOL', ['void *', 'size_t', 'DWORD', 'DWORD *']), VirtualFree: P('BOOL', ['void *', 'size_t', 'DWORD']),
  CreateProcessA: P('BOOL', ['LPCSTR', 'LPSTR', 'void *', 'void *', 'BOOL', 'DWORD', 'void *', 'LPCSTR', 'void *', 'void *']), CreateProcessW: P('BOOL', ['LPCWSTR', 'LPWSTR', 'void *', 'void *', 'BOOL', 'DWORD', 'void *', 'LPCWSTR', 'void *', 'void *']),
  ExitProcess: { ret: 'void', params: ['UINT'], noreturn: true }, GetLastError: P('DWORD', []), Sleep: P('void', ['DWORD']), GetTickCount: P('DWORD', []),
  RegOpenKeyExA: P('LONG', ['HKEY', 'LPCSTR', 'DWORD', 'DWORD', 'HKEY *']), RegSetValueExA: P('LONG', ['HKEY', 'LPCSTR', 'DWORD', 'DWORD', 'const void *', 'DWORD']),
  WinExec: P('UINT', ['LPCSTR', 'UINT']), ShellExecuteA: P('HINSTANCE', ['HWND', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'LPCSTR', 'int']),
  IsDebuggerPresent: P('BOOL', []), OutputDebugStringA: P('void', ['LPCSTR']), lstrlenA: P('int', ['LPCSTR']), lstrcmpA: P('int', ['LPCSTR', 'LPCSTR']),
};

/** Prototype for an imported or well known function name (leading underscores of Mach-O names and @version suffixes ignored). */
export function protoOf(name: string | undefined): Proto | undefined {
  if (!name) return undefined;
  let n = name.replace(/@.*$/, '').replace(/^\[|\]$/g, '');
  if (Object.prototype.hasOwnProperty.call(DB, n)) return DB[n];
  n = n.replace(/^_/, '');
  if (Object.prototype.hasOwnProperty.call(DB, n)) return DB[n];
  n = n.replace(/^(__imp_|imp_)/, '');
  return Object.prototype.hasOwnProperty.call(DB, n) ? DB[n] : undefined;
}

const W: Record<string, number> = {
  void: 0, char: 1, 'unsigned char': 1, short: 2, 'unsigned short': 2, int: 4, 'unsigned int': 4, UINT: 4, DWORD: 4, BOOL: 4, LONG: 4, long: 8, 'unsigned long': 8,
  'long long': 8, 'unsigned long long': 8, size_t: 8, ssize_t: 8, off_t: 8, time_t: 8, pid_t: 4, socklen_t: 4, double: 8,
};

/** byte width of a C type name for the given pointer size (pointers and handles are pointer sized) */
export function typeWidth(t: string, ptr: number): number {
  if (t in W) return t === 'long' || t === 'unsigned long' || t === 'size_t' || t === 'ssize_t' || t === 'off_t' || t === 'time_t' ? ptr : W[t]!;
  return ptr;
}

export function isPointerType(t: string): boolean { return t.includes('*') || /^(LP|H)[A-Z]*$|^FARPROC$|^HANDLE$/.test(t); }
export function isStringType(t: string): boolean { return /\bchar \*$/.test(t) || t === 'LPCSTR' || t === 'LPSTR'; }
