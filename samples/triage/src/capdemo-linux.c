/* RevLens triage fixture (Linux). Written for this repo, public domain (CC0).
 *
 * A harmless program that exercises the libc calls and code patterns a capability
 * triage engine looks for, so the rule pack can be tested on a real compiled binary
 * without keeping any malware in the repository. Everything here only reads state and
 * prints it. The two actions with side effects (starting a process, opening a socket)
 * run only when asked for on the command line, start /bin/true, and connect to
 * localhost only.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

__attribute__((noinline)) void xor_decode(unsigned char *buf, int n, unsigned char key) {
  for (int i = 0; i < n; i++) buf[i] ^= key;
}

__attribute__((noinline)) unsigned int crc32_buf(const unsigned char *p, int n) {
  unsigned int c = 0xFFFFFFFFu;
  for (int i = 0; i < n; i++) {
    c ^= p[i];
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
}

__attribute__((noinline)) int traced_by_debugger(void) {
  /* reads TracerPid from /proc/self/status, then tries PTRACE_TRACEME */
  char line[256];
  int pid = 0;
  FILE *f = fopen("/proc/self/status", "r");
  if (f) {
    while (fgets(line, sizeof(line), f)) if (strncmp(line, "TracerPid:", 10) == 0) pid = atoi(line + 10);
    fclose(f);
  }
  if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) return 1;
  return pid != 0;
}

__attribute__((noinline)) void host_info(void) {
  struct utsname u;
  if (uname(&u) == 0) printf("%s %s %s\n", u.sysname, u.nodename, u.release);
  char host[256];
  if (gethostname(host, sizeof(host)) == 0) printf("host %s\n", host);
  const char *user = getenv("USER");
  printf("user %s\n", user ? user : "?");
}

__attribute__((noinline)) void list_files(void) {
  DIR *d = opendir(".");
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d))) printf("file %s\n", e->d_name);
  closedir(d);
}

__attribute__((noinline)) void read_self(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return;
  unsigned char buf[256];
  ssize_t got = read(fd, buf, sizeof(buf));
  if (got > 0) printf("crc32 %08x\n", crc32_buf(buf, (int)got));
  close(fd);
}

__attribute__((noinline)) void timing_check(void) {
  struct timespec a, b;
  clock_gettime(CLOCK_MONOTONIC, &a);
  usleep(1000);
  clock_gettime(CLOCK_MONOTONIC, &b);
  printf("slept %ld ns\n", (long)(b.tv_nsec - a.tv_nsec));
}

__attribute__((noinline)) void run_true(void) {
  pid_t p = fork();
  if (p == 0) {
    char *args[] = { "/bin/true", NULL };
    execve("/bin/true", args, NULL);
    _exit(127);
  }
  if (p > 0) waitpid(p, NULL, 0);
}

__attribute__((noinline)) void local_socket(void) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo("localhost", "8080", &hints, &res) != 0) return;
  int s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (s >= 0 && connect(s, res->ai_addr, res->ai_addrlen) == 0) send(s, "GET / HTTP/1.0\r\n\r\n", 18, 0);
  if (s >= 0) close(s);
  freeaddrinfo(res);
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
  printf("%s traced=%d\n", (char *)msg, traced_by_debugger());
  host_info();
  list_files();
  read_self(argv[0]);
  timing_check();
  stack_string();
  if (argc > 1 && strcmp(argv[1], "--run") == 0) run_true();
  if (argc > 1 && strcmp(argv[1], "--net") == 0) local_socket();
  return 0;
}
