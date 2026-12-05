// decomp.c: fixtures for the structured decompiler in @revlens/disasm. Written for this repo,
// public domain / CC0. Each function exercises one construct; the tests check facts that follow
// from this source (operators, constants, strings, loop and branch shapes).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

struct point { int x; int y; const char *name; };

volatile int sink;

// short circuit && and || (AArch64 uses ccmp chains for these)
NOINLINE int in_box(int x, int y) {
  if (x >= 10 && x <= 20 && y > 0) return 1;
  if (x < 0 || y < 0) return -1;
  return 0;
}

// floating point compares (ucomisd / fcmp)
NOINLINE int classify_temp(double t) {
  if (t < 0.0) return 0;
  if (t > 100.0) return 2;
  return 1;
}

// struct field access through a pointer
NOINLINE int point_score(const struct point *p) {
  if (p->name && strcmp(p->name, "origin") == 0) return 0;
  return p->x * 3 + p->y;
}

// nested loops with a break out of the inner loop
NOINLINE int count_pairs(const int *a, int n, int target) {
  int c = 0;
  for (int i = 0; i < n; i++) {
    for (int j = i + 1; j < n; j++) {
      if (a[i] + a[j] == target) { c++; break; }
    }
  }
  return c;
}

// string walk: while loop over a char pointer
NOINLINE size_t count_char(const char *s, char ch) {
  size_t n = 0;
  while (*s) {
    if (*s == ch) n++;
    s++;
  }
  return n;
}

// do/while with a call in the body
NOINLINE int drain(int budget) {
  int steps = 0;
  do {
    sink = budget;
    budget -= 7;
    steps++;
  } while (budget > 0);
  return steps;
}

// early returns and a library call chain
NOINLINE char *dup_upper(const char *s) {
  if (!s) return NULL;
  size_t n = strlen(s);
  char *out = malloc(n + 1);
  if (!out) return NULL;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
  }
  out[n] = 0;
  return out;
}

// unsigned compare and shifts
NOINLINE unsigned mix(unsigned a, unsigned b) {
  unsigned r = (a << 5) ^ (b >> 3);
  if (r > 1000u) r -= 1000u;
  return r | 1u;
}

int main(int argc, char **argv) {
  struct point p = { argc, argc * 2, argc > 2 ? "origin" : "p" };
  int arr[6] = { 1, 2, 3, 4, 5, argc };
  int r = in_box(argc * 7, argc - 1);
  r += classify_temp(argc * 33.5);
  r += point_score(&p);
  r += count_pairs(arr, 6, 7);
  r += (int)count_char(argv[0], '/');
  r += drain(argc * 50);
  char *u = dup_upper(argc > 1 ? argv[1] : "revlens");
  if (u) { puts(u); free(u); }
  printf("%u %d\n", mix((unsigned)argc, 77u), r);
  return 0;
}
