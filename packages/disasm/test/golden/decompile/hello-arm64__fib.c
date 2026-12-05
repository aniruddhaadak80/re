// fib @ 0x1010840: 20 instructions, 5 blocks; structured decompile (arm64, aapcs64)
int32_t fib(int32_t a1)
{
  int32_t v1;
  int32_t v2;
  int32_t v3;

  if (a1 >= 2) {
    v1 = 0;
    do {
      v2 = a1;
      v3 = fib(a1 - 1);
      a1 = v2 - 2;
      v1 = v3 + v1;
    } while ((uint32_t)v2 > 3);
    return a1 + v1;
  }
  v1 = 0;
  return a1 + v1;
}
