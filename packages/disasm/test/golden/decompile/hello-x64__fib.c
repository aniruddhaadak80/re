// fib @ 0x1001920: 25 instructions, 5 blocks; structured decompile (x86_64, sysv)
int32_t fib(int32_t a1)
{
  int32_t v1;
  int32_t v2;
  int32_t v3;
  bool v4;

  v1 = a1;
  v2 = 0;
  if (a1 >= 2) {
    v2 = 0;
    do {
      v3 = v1 - 2;
      v2 += fib(v1 - 1);
      v4 = (uint32_t)v1 > 3;
      v1 = v3;
    } while (v4);
    return v2 + v3;
  }
  v3 = v1;
  return v2 + v3;
}
