/* patchsrv.c: a tiny record parser in two versions, for RevLens patch diffing tests.
 * Written for this repo, public domain / CC0.
 *
 * Build without -DPATCHED for version 1 (vulnerable) and with -DPATCHED for version 2 (fixed).
 * What the patch changes, function by function (the golden expectations in
 * samples/disasm/patch-reference.json follow this list):
 *   parse_record    v1 copies a caller controlled length into a 64 byte stack buffer with memcpy;
 *                   v2 adds a bounds check (cmp + branch) before the copy and a new error return.
 *   dup_name        v1 allocates strlen(name) bytes and copies with strcpy (off by one);
 *                   v2 allocates strlen(name) + 1 and copies with memcpy (strcpy no longer imported).
 *   alloc_table     v1 allocates count * 8 (32 bit multiply can wrap); v2 rejects count > 0x1000000
 *                   first and allocates count * 16.
 *   format_greeting v1 sprintf into a fixed buffer; v2 snprintf with the buffer size.
 *   checksum, banner, main   unchanged (identical code in both versions).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct record { unsigned char tag; unsigned char data[64]; unsigned len; };

__attribute__((noinline)) unsigned checksum(const unsigned char *p, unsigned n) {
  unsigned h = 2166136261u;
  for (unsigned i = 0; i < n; i++) h = (h ^ p[i]) * 16777619u;
  return h;
}

__attribute__((noinline)) int parse_record(struct record *r, const unsigned char *in, unsigned n) {
  if (n < 2) return -1;
  unsigned len = in[1];
#ifdef PATCHED
  if (len > sizeof r->data || len > n - 2) return -2;
#endif
  r->tag = in[0];
  memcpy(r->data, in + 2, len);
  r->len = len;
  return (int)checksum(r->data, len);
}

__attribute__((noinline)) char *dup_name(const char *name) {
  size_t n = strlen(name);
#ifdef PATCHED
  char *s = malloc(n + 1);
  if (!s) return NULL;
  memcpy(s, name, n + 1);
#else
  char *s = malloc(n);
  strcpy(s, name);
#endif
  return s;
}

__attribute__((noinline)) unsigned long *alloc_table(unsigned count) {
#ifdef PATCHED
  if (count > 0x1000000u) return NULL;
  return calloc(1, (size_t)count * 16);
#else
  return malloc(count * 8u);
#endif
}

__attribute__((noinline)) int format_greeting(char *out, const char *who) {
#ifdef PATCHED
  return snprintf(out, 32, "hello, %s!", who);
#else
  return sprintf(out, "hello, %s!", who);
#endif
}

__attribute__((noinline)) void banner(void) {
  puts("patchsrv record parser");
}

int main(int argc, char **argv) {
  banner();
  struct record r;
  unsigned char buf[200];
  size_t n = fread(buf, 1, sizeof buf, stdin);
  int c = parse_record(&r, buf, (unsigned)n);
  char *name = dup_name(argc > 1 ? argv[1] : "anon");
  char greet[32];
  format_greeting(greet, name);
  unsigned long *t = alloc_table((unsigned)n);
  printf("%s %d %p\n", greet, c, (void *)t);
  free(t);
  free(name);
  return 0;
}
