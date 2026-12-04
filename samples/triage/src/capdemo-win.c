/* RevLens triage fixture (Windows). Written for this repo, public domain (CC0).
 *
 * A harmless program that exercises the Windows APIs and code patterns a capability
 * triage engine looks for, so the rule pack can be tested on a real compiled binary
 * without keeping any malware in the repository. Everything here only reads state and
 * prints it. The two actions with side effects (starting a process, opening a socket)
 * run only when asked for on the command line, start `cmd.exe /c ver`, and connect to
 * 127.0.0.1 only.
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* single byte XOR "decode" of a greeting: the classic loop shape */
__attribute__((noinline)) void xor_decode(unsigned char *buf, int n, unsigned char key) {
  for (int i = 0; i < n; i++) buf[i] ^= key;
}

/* CRC32 with the reflected polynomial constant 0xEDB88320 */
__attribute__((noinline)) unsigned int crc32_buf(const unsigned char *p, int n) {
  unsigned int c = 0xFFFFFFFFu;
  for (int i = 0; i < n; i++) {
    c ^= p[i];
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
}

/* FNV-1a, a hash often used to look up API names by hash */
__attribute__((noinline)) unsigned int fnv1a(const char *s) {
  unsigned int h = 0x811C9DC5u;
  while (*s) { h ^= (unsigned char)*s++; h *= 0x01000193u; }
  return h;
}

__attribute__((noinline)) int debugger_check(void) {
  BOOL remote = FALSE;
  CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
  return IsDebuggerPresent() || remote;
}

__attribute__((noinline)) void timing_check(void) {
  DWORD a = GetTickCount();
  Sleep(10);
  DWORD b = GetTickCount();
  LARGE_INTEGER q;
  QueryPerformanceCounter(&q);
  printf("tick delta %lu, qpc %lld\n", (unsigned long)(b - a), (long long)q.QuadPart);
}

__attribute__((noinline)) void host_info(void) {
  char name[MAX_COMPUTERNAME_LENGTH + 1];
  DWORD n = sizeof(name);
  if (GetComputerNameA(name, &n)) printf("computer %s\n", name);
  char user[256];
  DWORD un = sizeof(user);
  if (GetUserNameA(user, &un)) printf("user %s\n", user);
  OSVERSIONINFOA v;
  memset(&v, 0, sizeof(v));
  v.dwOSVersionInfoSize = sizeof(v);
  GetVersionExA(&v);
  printf("windows %lu.%lu\n", v.dwMajorVersion, v.dwMinorVersion);
}

__attribute__((noinline)) void registry_read(void) {
  HKEY k;
  if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_READ, &k) == ERROR_SUCCESS) {
    char data[512];
    DWORD len = sizeof(data);
    if (RegQueryValueExA(k, "RevLensDemo", NULL, NULL, (LPBYTE)data, &len) == ERROR_SUCCESS) printf("run value present\n");
    RegCloseKey(k);
  }
}

__attribute__((noinline)) void list_files(void) {
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(".\\*", &fd);
  if (h == INVALID_HANDLE_VALUE) return;
  do printf("file %s\n", fd.cFileName); while (FindNextFileA(h, &fd));
  FindClose(h);
}

__attribute__((noinline)) void read_self(const char *path) {
  HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
  if (h == INVALID_HANDLE_VALUE) return;
  unsigned char buf[256];
  DWORD got = 0;
  if (ReadFile(h, buf, sizeof(buf), &got, NULL)) printf("crc32 of first %lu bytes: %08x\n", (unsigned long)got, crc32_buf(buf, (int)got));
  CloseHandle(h);
}

__attribute__((noinline)) void dynamic_resolve(void) {
  HMODULE m = LoadLibraryA("kernel32.dll");
  FARPROC f = m ? GetProcAddress(m, "GetTickCount64") : NULL;
  printf("GetTickCount64 at %p, hash %08x\n", (void *)f, fnv1a("GetTickCount64"));
}

__attribute__((noinline)) void list_processes(void) {
  /* only counts the entries of the process list */
  typedef BOOL (WINAPI *EnumProcs)(DWORD *, DWORD, DWORD *);
  HMODULE psapi = LoadLibraryA("psapi.dll");
  EnumProcs ep = psapi ? (EnumProcs)GetProcAddress(psapi, "EnumProcesses") : NULL;
  DWORD ids[1024], cb = 0;
  if (ep && ep(ids, sizeof(ids), &cb)) printf("%lu processes\n", (unsigned long)(cb / sizeof(DWORD)));
}

__attribute__((noinline)) void run_ver(void) {
  STARTUPINFOA si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  char cmd[] = "cmd.exe /c ver";
  if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  }
}

__attribute__((noinline)) void local_socket(void) {
  WSADATA w;
  if (WSAStartup(MAKEWORD(2, 2), &w)) return;
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(8080);
  a.sin_addr.s_addr = inet_addr("127.0.0.1");
  if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) send(s, "GET / HTTP/1.0\r\n\r\n", 18, 0);
  closesocket(s);
  WSACleanup();
}

__attribute__((noinline)) void stack_string(void) {
  volatile char s[12];
  s[0] = 'r'; s[1] = 'e'; s[2] = 'v'; s[3] = 'l'; s[4] = 'e'; s[5] = 'n';
  s[6] = 's'; s[7] = '-'; s[8] = 'd'; s[9] = 'e'; s[10] = 'm'; s[11] = 0;
  printf("%s\n", (const char *)s);
}

int main(int argc, char **argv) {
  unsigned char msg[] = { 'h' ^ 0x5A, 'i' ^ 0x5A, '!' ^ 0x5A, 0 ^ 0x5A };
  xor_decode(msg, sizeof(msg), 0x5A);
  printf("%s debugger=%d\n", (char *)msg, debugger_check());
  timing_check();
  host_info();
  registry_read();
  list_files();
  read_self(argv[0]);
  dynamic_resolve();
  list_processes();
  stack_string();
  if (argc > 1 && strcmp(argv[1], "--run") == 0) run_ver();
  if (argc > 1 && strcmp(argv[1], "--net") == 0) local_socket();
  return 0;
}
